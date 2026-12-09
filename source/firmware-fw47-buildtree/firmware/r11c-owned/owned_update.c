/* Existing Android OTA framing, source-owned bounds and public SDK flash APIs. */
#include "owned_update.h"
#include "trace.h"
#include "owned_ble.h"
#include "owned_memory.h"
#include "board.h"
#include "../../analysis/r11c-1304-stock/runtime-port/hid_runtime.h"
#include "runtime_bridge.h"
#include "dfu_flash.h"
#include "flash_device.h"
#include "gatt.h"
enum { IDLE, STARTED, DATA, VERIFIED, REBOOTING, FAILED };
enum { MAX_PACKAGE=0x24050, MIN_PACKAGE=0x2800, STAGING=0x84e000, APPLICATION=0x826000 };
static T_SERVER_ID service_id=255;
static uint8_t initialized,subscribed,phase;
/* One aligned byte load is safe for GPIO IRQ readers; parser state is APP-only. */
static volatile uint8_t update_gate;
static uint8_t disconnect_requested;
static uint32_t last_activity;
static struct pwn_owned_link subscription,source;
static uint32_t total,received,body_sum,expected_body_sum;
static uint16_t total_crc,expected_crc,package_sum,expected_sum,block,used,needed;
/* dfu_update requires4B alignment; data starts at frame offset8. */
static union { uint32_t alignment; uint8_t bytes[1032]; } input;
static uint16_t u16(const uint8_t *p){return (uint16_t)(p[0]|(uint16_t)p[1]<<8);}
static uint32_t u32(const uint8_t *p){return (uint32_t)u16(p)|(uint32_t)u16(p+2)<<16;}
static uint16_t crc(uint16_t value,const uint8_t *p,unsigned n){
 while(n--){value^=*p++;for(unsigned i=0;i<8;i++)value=(value>>1)^((value&1)?0xa001:0);}return value;
}
static int same(const struct pwn_owned_link *a,const struct pwn_owned_link *b){return a->epoch==b->epoch&&a->conn==b->conn&&!pwn_compare(a->peer,b->peer,7);}
static int authorized(uint8_t conn,struct pwn_owned_link *link){return pwn_owned_link_snapshot(conn,link)&&orbit_runtime_owner(conn);}
static int idle_core(void){
 struct orbit_runtime *s=orbit_runtime_state();
 return s&&s->operational&&!orbit_runtime_active()&&!s->upload.active&&!s->intent&&!s->owner_departing&&!s->security.window&&!s->security.enrolling&&!s->security.claim&&!s->security.auth_requested;
}
_Static_assert(FLASH_OFFSET_TO_NO_CACHE==0x01000000u,"This board requires the documented BEE3 no-cache offset");
static int layout_address(uint32_t raw,uint32_t expected){return raw==expected||raw==expected+FLASH_OFFSET_TO_NO_CACHE;}
static int layout(void){
 return !is_ota_support_bank_switch()&&layout_address(get_header_addr_by_img_id(AppPatch),APPLICATION)&&
  layout_address(get_temp_ota_bank_addr_by_img_id(AppPatch),STAGING)&&get_temp_ota_bank_size_by_img_id(AppPatch)>=0x24000;
}
#ifndef PWNRING_UPDATE_ADMISSION_DIAGNOSTIC
#define PWNRING_UPDATE_ADMISSION_DIAGNOSTIC 0
#endif
#if PWNRING_UPDATE_ADMISSION_DIAGNOSTIC
#if !PWNRING_BENCH_UART_INPUT
#error "Update admission diagnostics require the opened bench UART variant"
#endif
/* First rejection per boot only. No policy state, payload or peer bytes. */
struct update_diag_work { uint32_t known,bad; };
static struct { volatile uint32_t reason;uint32_t known,bad,state,conn,service,index,type,n,buffer; } update_diag;
static uint8_t update_diag_reported;
/* First registered callback only; unknown stages never imply failure/success. */
static struct { volatile uint32_t entered;uint32_t args,shape,type,result,state,phase; } update_write_diag;
static uint32_t update_write_depth;
static uint8_t update_write_reported,update_enabled_reported;
/* First command4 precommit operands only; no post-ready instrumentation. */
static struct { volatile uint32_t entered;uint32_t known,bad,phase,n,received,total,crc,expected_crc,sum,expected_sum,body,expected_body; } update_precommit;
static uint8_t update_precommit_reported;
static int update_precommit_begin(unsigned n){
 uint32_t mask=runtime_irq_lock();int capture=!update_precommit.entered;
 if(capture){
  update_precommit.phase=phase;update_precommit.n=n;update_precommit.received=received;update_precommit.total=total;
  update_precommit.crc=total_crc;update_precommit.expected_crc=expected_crc;update_precommit.sum=package_sum;update_precommit.expected_sum=expected_sum;
  update_precommit.body=body_sum;update_precommit.expected_body=expected_body_sum;update_precommit.entered=1;
 }
 runtime_irq_unlock(mask);return capture;
}
static int update_precommit_pred(int capture,unsigned bit,int bad){
 if(capture){update_precommit.known|=1u<<bit;if(bad)update_precommit.bad|=1u<<bit;}return bad;
}
static void update_precommit_report(void){
 if(update_write_depth||!update_precommit.entered||update_precommit_reported)return;update_precommit_reported=1;
 DBG_DIRECT("PWNUPDATE23 LEAD");
 DBG_DIRECT("PWNUPDATE23 PRE known=%x bad=%x",(unsigned)update_precommit.known,(unsigned)update_precommit.bad);
 DBG_DIRECT("PWNUPDATE23 PRE phase=%x n=%x",(unsigned)update_precommit.phase,(unsigned)update_precommit.n);
 DBG_DIRECT("PWNUPDATE23 PRE received=%x total=%x",(unsigned)update_precommit.received,(unsigned)update_precommit.total);
 DBG_DIRECT("PWNUPDATE23 PRE crc=%x expected=%x",(unsigned)update_precommit.crc,(unsigned)update_precommit.expected_crc);
 DBG_DIRECT("PWNUPDATE23 PRE sum=%x expected=%x",(unsigned)update_precommit.sum,(unsigned)update_precommit.expected_sum);
 DBG_DIRECT("PWNUPDATE23 PRE body=%x expected=%x",(unsigned)update_precommit.body,(unsigned)update_precommit.expected_body);
}
#define UPDATE_PRECOMMIT_BEGIN(n) int precommit_capture=update_precommit_begin(n);
#define UPDATE_PRECOMMIT_PRED(bit,...) update_precommit_pred(precommit_capture,bit,(__VA_ARGS__))
/* One raw read-only layout snapshot, replayed only after manual SYNC (max three). */
static struct { uint32_t known,bank,header,temp,size,at,status,match; } update_layout_cache;
static volatile uint8_t update_layout_requested;
static uint8_t update_layout_reports;
void pwn_owned_update_layout_report_request(void){if(update_layout_reports<3)update_layout_requested=1;}
static int update_layout_idle(void){return !update_write_depth&&!update_gate&&phase==IDLE&&!disconnect_requested&&pwn_owned_stack_ready();}
static void update_layout_capture(uint32_t now_ms){
 update_layout_cache.at=now_ms;update_layout_cache.status=1;
 update_layout_cache.bank=update_layout_cache.header=update_layout_cache.temp=update_layout_cache.size=UINT32_MAX;
#define LAYOUT_READ(field,bit,expression) do {if(!update_layout_idle()){update_layout_cache.status=2;return;}update_layout_cache.field=(expression);update_layout_cache.known|=1u<<(bit);}while(0)
 LAYOUT_READ(bank,0,(uint32_t)is_ota_support_bank_switch());
 LAYOUT_READ(header,1,get_header_addr_by_img_id(AppPatch));
 LAYOUT_READ(temp,2,get_temp_ota_bank_addr_by_img_id(AppPatch));
 LAYOUT_READ(size,3,get_temp_ota_bank_size_by_img_id(AppPatch));
#undef LAYOUT_READ
 if(!update_layout_idle())update_layout_cache.status=2;
}
static void update_layout_poll(uint32_t now_ms){
 if(!update_layout_requested||update_layout_reports==3||!update_layout_idle())return;
 if(!update_layout_cache.status){
  update_layout_capture(now_ms);
  update_layout_cache.match=((update_layout_cache.known&1u)&&!update_layout_cache.bank?1u:0u)|
   ((update_layout_cache.known&2u)&&update_layout_cache.header==APPLICATION?2u:0u)|
   ((update_layout_cache.known&4u)&&update_layout_cache.temp==STAGING?4u:0u)|
   ((update_layout_cache.known&8u)&&update_layout_cache.size>=0x24000?8u:0u);
 }
 if(!update_layout_idle())return;
 update_layout_requested=0;unsigned r=++update_layout_reports;
 /* Disposable leader; essential record framing stays strict. */
 DBG_DIRECT("PWNUPDATE21 LEAD r=%x",r);
 DBG_DIRECT("PWNUPDATE21 SNAP r=%x known=%x",r,(unsigned)update_layout_cache.known);
 DBG_DIRECT("PWNUPDATE21 BANK r=%x raw=%x",r,(unsigned)update_layout_cache.bank);
 DBG_DIRECT("PWNUPDATE21 HEADER r=%x raw=%x",r,(unsigned)update_layout_cache.header);
 DBG_DIRECT("PWNUPDATE21 TEMP r=%x raw=%x",r,(unsigned)update_layout_cache.temp);
 DBG_DIRECT("PWNUPDATE21 SIZE r=%x raw=%x",r,(unsigned)update_layout_cache.size);
 DBG_DIRECT("PWNUPDATE21 MATCH r=%x bits=%x",r,(unsigned)update_layout_cache.match);
 DBG_DIRECT("PWNUPDATE21 META r=%x at=%x",r,(unsigned)update_layout_cache.at);
 DBG_DIRECT("PWNUPDATE21 END r=%x status=%x",r,(unsigned)update_layout_cache.status);
}
static int update_write_current(void){return update_write_depth==1&&update_write_diag.entered&&!(update_write_diag.state&2u);}
static bool update_write_ack(unsigned command,unsigned result,uint8_t conn,T_SERVER_ID service,uint16_t index,uint8_t *p,uint16_t n,T_GATT_PDU_TYPE type){
 int capture=update_write_current();
 if(capture)update_write_diag.state=(update_write_diag.state&0x0000ffffu)|32u|((command&255u)<<16)|((result&255u)<<24);
 bool sent=server_send_data(conn,service,index,p,n,type);
 if(capture)update_write_diag.state|=64u|(sent?128u:0u);
 return sent;
}
static void update_write_report(void){
 if(update_write_depth)return;
 if(!update_enabled_reported){update_enabled_reported=1;DBG_DIRECT("PWNUPDATE20 ENABLED");}
 if(!update_write_diag.entered||update_write_reported)return;update_write_reported=1;
 DBG_DIRECT("PWNUPDATE20 WRITE args=%x shape=%x",(unsigned)update_write_diag.args,(unsigned)update_write_diag.shape);
 DBG_DIRECT("PWNUPDATE20 WRITE type=%x result=%x",(unsigned)update_write_diag.type,(unsigned)update_write_diag.result);
 DBG_DIRECT("PWNUPDATE20 WRITE state=%x phase=%x",(unsigned)update_write_diag.state,(unsigned)update_write_diag.phase);
}
#define UPDATE_ACK(command,result,...) update_write_ack(command,result,__VA_ARGS__)
#define UPDATE_WRITE_FUNCTION write_value_body
#define UPDATE_EXECUTE(...) update_write_execute(__VA_ARGS__)

static int update_diag_pred(struct update_diag_work *d,unsigned bit,int bad){
 d->known|=(uint32_t)1u<<bit;if(bad)d->bad|=(uint32_t)1u<<bit;return bad;
}
static int update_diag_authorized(struct update_diag_work *d,unsigned bit,uint8_t conn,struct pwn_owned_link *link){
 return !update_diag_pred(d,bit,!pwn_owned_link_snapshot(conn,link))&&
  !update_diag_pred(d,bit+1,!orbit_runtime_owner(conn));
}
static void update_diag_reject(struct update_diag_work *d,unsigned reason,uint8_t conn,T_SERVER_ID service,uint16_t index,T_WRITE_TYPE type,uint16_t n){
 uint32_t mask=runtime_irq_lock();
 if(!update_diag.reason){
  update_diag.known=d->known;update_diag.bad=d->bad;update_diag.state=(uint32_t)phase|((uint32_t)subscribed<<8)|((uint32_t)update_gate<<16);
  update_diag.conn=conn;update_diag.service=(uint32_t)service|((uint32_t)service_id<<8);update_diag.index=index;update_diag.type=(uint32_t)type;
  update_diag.n=n;update_diag.buffer=(uint32_t)used|((uint32_t)needed<<16);update_diag.reason=reason;
 }
 runtime_irq_unlock(mask);
}
static void update_diag_report(void){
 if(update_write_depth)return;update_write_report();
 if(!update_diag.reason||update_diag_reported)return;update_diag_reported=1;
 DBG_DIRECT("PWNUPDATE19 REJECT reason=%x known=%x",(unsigned)update_diag.reason,(unsigned)update_diag.known);
 DBG_DIRECT("PWNUPDATE19 REJECT bad=%x state=%x",(unsigned)update_diag.bad,(unsigned)update_diag.state);
 DBG_DIRECT("PWNUPDATE19 REJECT conn=%x service=%x",(unsigned)update_diag.conn,(unsigned)update_diag.service);
 DBG_DIRECT("PWNUPDATE19 REJECT index=%x type=%x",(unsigned)update_diag.index,(unsigned)update_diag.type);
 DBG_DIRECT("PWNUPDATE19 REJECT n=%x buffer=%x",(unsigned)update_diag.n,(unsigned)update_diag.buffer);
}
#define UPDATE_DIAG_WORK struct update_diag_work d={0,0};
#define UPDATE_DIAG_PRED(bit,...) update_diag_pred(&d,bit,(__VA_ARGS__))
#define UPDATE_DIAG_AUTH(bit) update_diag_authorized(&d,bit,conn,&current)
#define UPDATE_DIAG_REJECT(reason,result) (update_diag_reject(&d,reason,conn,service,index,type,n),result)
#else
#define UPDATE_PRECOMMIT_BEGIN(n)
#define UPDATE_PRECOMMIT_PRED(bit,...) __VA_ARGS__
#define UPDATE_ACK(command,result,...) server_send_data(__VA_ARGS__)
#define UPDATE_WRITE_FUNCTION write_value
#define UPDATE_EXECUTE(...) execute(__VA_ARGS__)
#define UPDATE_DIAG_WORK
#define UPDATE_DIAG_PRED(bit,...) __VA_ARGS__
#define UPDATE_DIAG_AUTH(bit) authorized(conn,&current)
#define UPDATE_DIAG_REJECT(reason,result) result
#endif
int pwn_owned_update_busy(void){return update_gate!=0;}
void pwn_owned_update_poll(uint32_t now_ms){
#if PWNRING_UPDATE_ADMISSION_DIAGNOSTIC
 if(!pwn_owned_app_context())return;
 update_layout_poll(now_ms);
 update_diag_report();
 update_precommit_report();
 if(!update_gate||disconnect_requested)return;
#else
 if(!pwn_owned_app_context()||!update_gate||disconnect_requested)return;
#endif
 /* A verified staging image is already ready and may activate on reboot.
  * Inactivity is not permission to reset or retry a committed transfer. */
 if(phase==VERIFIED||phase==REBOOTING)return;
 if(phase!=FAILED&&(uint32_t)(now_ms-last_activity)<30000u)return;
 struct pwn_owned_link current;
 if(!pwn_owned_link_snapshot(source.conn,&current)||!same(&source,&current))return;
 disconnect_requested=1;phase=FAILED;runtime_disconnect(source.conn);
 /* Keep the gate and parser fenced until the actual GAP disconnect cleanup. */
}
void pwn_owned_update_disconnected(void){
 pwn_owned_board_cancel_input();
 subscribed=phase=0;used=needed=0;pwn_fill(&source,0,sizeof(source));pwn_fill(&subscription,0,sizeof(subscription));
 last_activity=0;disconnect_requested=0;update_gate=0;
}
static int ack(unsigned command,unsigned result){
 uint8_t out[7]={0xbc,(uint8_t)command,1,0,0,0,(uint8_t)result};uint16_t value=crc(0xffff,out+6,1);out[4]=(uint8_t)value;out[5]=(uint8_t)(value>>8);
 if(UPDATE_ACK(command,result,source.conn,service_id,4,out,sizeof(out),GATT_PDU_TYPE_NOTIFICATION))return 1;
 phase=FAILED;PWN_OWNED_FAIL(PWN_FAILURE_UPDATE);return 0;
}
static int fail(unsigned command){phase=FAILED;(void)ack(command,1);return 0;}
static int first_block(const uint8_t *p,unsigned n){
 if(n!=1024||u32(p)!=0x81bdc3e5||u32(p+4)!=total-80||u32(p+8)!=total-80)return 0;
 static const char hardware[]="RT11C_V1.0";
 static const uint8_t rom_uuid[16]={0xf9,0x4c,0x6b,0x7e,0x11,0xc5,0xeb,0x11,0x82,0x82,0xf7,0x4a,0x0c,0x0c,0xef,0x5b};
 if(pwn_compare(p+0x30,hardware,sizeof(hardware)))return 0;
 if(pwn_compare(p+0x5c,rom_uuid,sizeof(rom_uuid)))return 0;
 for(unsigned i=0x30+sizeof(hardware);i<0x50;i++)if(p[i])return 0;
 unsigned end=0x10;while(end<0x30&&p[end]){if(p[end]<32||p[end]>126)return 0;end++;}
 if(end==0x10||end==0x30)return 0;
 for(unsigned i=end;i<0x30;i++)if(p[i])return 0;
 if(pwn_compare(p+0x10,"RT11C_",6)||p[0x50]!=12||(u16(p+0x52)&~0x80u)!=0x0901||u16(p+0x54)!=AppPatch||
    u32(p+0x58)!=total-0x450||u32(p+0x6c)!=0x826400||u32(p+0x78)!=APPLICATION)return 0;
 expected_body_sum=u32(p+12);return 1;
}
static void reboot_post(uint8_t conn,T_SERVER_ID service,uint16_t index,uint16_t length,uint8_t *value){
 (void)length;(void)value;struct pwn_owned_link current;
 if(service==service_id&&index==2&&phase==REBOOTING&&authorized(conn,&current)&&same(&current,&source)&&layout())dfu_fw_reboot(true);
}
static int execute(unsigned command,const uint8_t *p,unsigned n,P_FUN_WRITE_IND_POST_PROC *post){
 if(command==1){
  if(phase!=IDLE||n||!layout())return fail(command);
  phase=STARTED;total=received=body_sum=expected_body_sum=0;block=0;total_crc=0xffff;package_sum=0;return ack(command,0);
 }
 if(command==2){
  if(phase!=STARTED||n!=9||p[0]!=1)return fail(command);
  uint32_t size=u32(p+1);if(size<MIN_PACKAGE||size>MAX_PACKAGE||(size&3))return fail(command);
  total=size;expected_crc=u16(p+5);expected_sum=u16(p+7);phase=DATA;return ack(command,0);
 }
 if(command==3){
  if(phase!=DATA||n<3||received>=total||u16(p)!=block+1)return fail(command);
  unsigned size=n-2,left=total-received;if(size!=(left>1024?1024:left))return fail(command);
  uint8_t *bytes=(uint8_t *)p+2;if(!received&&!first_block(bytes,size))return fail(command);
  total_crc=crc(total_crc,bytes,size);
  for(unsigned i=0;i<size;i++){package_sum=(uint16_t)(package_sum+bytes[i]);if(received+i>=80)body_sum+=bytes[i];}
  unsigned skip=received?0:80;
  if(!layout())return fail(command);
  uint32_t result=dfu_update(AppPatch,received?received-80:0,size-skip,(uint32_t *)(void *)(bytes+skip),received==0);
  /* The SDK erase-failure exit bypasses its normal protection restoration. */
  lock_flash_bp();if(result!=DFU_UPDATE_SUCCESS)return fail(command);
  received+=size;block++;return ack(command,0);
 }
 if(command==4){
  UPDATE_PRECOMMIT_BEGIN(n)
  if(UPDATE_PRECOMMIT_PRED(0,phase!=DATA)||UPDATE_PRECOMMIT_PRED(1,n)||UPDATE_PRECOMMIT_PRED(2,received!=total)||UPDATE_PRECOMMIT_PRED(3,total_crc!=expected_crc)||UPDATE_PRECOMMIT_PRED(4,package_sum!=expected_sum)||UPDATE_PRECOMMIT_PRED(5,body_sum!=expected_body_sum)||UPDATE_PRECOMMIT_PRED(6,!layout())||UPDATE_PRECOMMIT_PRED(7,!dfu_check_checksum(AppPatch,0)))return fail(command);
  dfu_set_image_ready((T_IMG_CTRL_HEADER_FORMAT *)(uintptr_t)(STAGING+FLASH_OFFSET_TO_NO_CACHE));
  uint32_t word=0;if(!flash_auto_read_locked(STAGING+FLASH_OFFSET_TO_NO_CACHE,&word)||(word&(1u<<23)))return fail(command);
  phase=VERIFIED;return ack(command,0);
 }
 if(command==5&&phase==VERIFIED&&!n&&post){phase=REBOOTING;*post=reboot_post;return 1;}
 return fail(command);
}
#if PWNRING_UPDATE_ADMISSION_DIAGNOSTIC
static int update_write_execute(unsigned command,const uint8_t *p,unsigned n,P_FUN_WRITE_IND_POST_PROC *post){
 int capture=update_write_current();
 if(capture)update_write_diag.state=(update_write_diag.state&0xff00ffffu)|4u|((command&255u)<<16);
 int result=execute(command,p,n,post);
 if(capture)update_write_diag.state|=8u|(result?16u:0u);
 return result;
}
#endif
static T_APP_RESULT UPDATE_WRITE_FUNCTION(uint8_t conn,T_SERVER_ID service,uint16_t index,T_WRITE_TYPE type,uint16_t n,uint8_t *p,P_FUN_WRITE_IND_POST_PROC *post){
 struct pwn_owned_link current;UPDATE_DIAG_WORK
 if(UPDATE_DIAG_PRED(0,service!=service_id)||UPDATE_DIAG_PRED(1,index!=2)||UPDATE_DIAG_PRED(2,!p)||UPDATE_DIAG_PRED(3,!n)||UPDATE_DIAG_PRED(4,n>244)||UPDATE_DIAG_PRED(5,(type!=WRITE_REQUEST&&type!=WRITE_WITHOUT_RESPONSE))||UPDATE_DIAG_PRED(6,!subscribed)||UPDATE_DIAG_PRED(7,!UPDATE_DIAG_AUTH(24))||UPDATE_DIAG_PRED(8,!same(&current,&subscription)))return UPDATE_DIAG_REJECT(1,APP_RESULT_APP_ERR);
 if(!pwn_owned_update_busy()){
  /* Earlier queued controls must finish before exclusive update starts. */
  (void)qring_runtime_dispatch_queued();uint32_t mask=runtime_irq_lock();
  int pending=runtime_event_queue_storage.count||runtime_event_queue_storage.fault_pending;runtime_irq_unlock(mask);
  if(UPDATE_DIAG_PRED(10,pending)||UPDATE_DIAG_PRED(11,!idle_core())||UPDATE_DIAG_PRED(12,!UPDATE_DIAG_AUTH(26))||UPDATE_DIAG_PRED(13,!same(&current,&subscription))||UPDATE_DIAG_PRED(18,!pwn_owned_board_prepare_update()))return UPDATE_DIAG_REJECT(2,APP_RESULT_APP_ERR);
  source=current;last_activity=runtime_ticks();update_gate=1;pwn_owned_board_cancel_input();
 }
 if(UPDATE_DIAG_PRED(14,!same(&source,&current))||UPDATE_DIAG_PRED(15,!idle_core())||UPDATE_DIAG_PRED(16,phase==FAILED)||UPDATE_DIAG_PRED(17,phase==REBOOTING))return UPDATE_DIAG_REJECT(3,APP_RESULT_APP_ERR);
 if(UPDATE_DIAG_PRED(20,n>sizeof(input.bytes)-used)){phase=FAILED;return UPDATE_DIAG_REJECT(4,APP_RESULT_INVALID_VALUE_SIZE);}
 pwn_copy(input.bytes+used,p,n);used+=n;
 if(used>=6&&!needed){unsigned size=u16(input.bytes+2);if(UPDATE_DIAG_PRED(21,input.bytes[0]!=0xbc)||UPDATE_DIAG_PRED(22,size>1026)){phase=FAILED;return UPDATE_DIAG_REJECT(5,APP_RESULT_INVALID_PDU);}needed=(uint16_t)(size+6);}
 if(needed&&UPDATE_DIAG_PRED(23,used>needed)){phase=FAILED;return UPDATE_DIAG_REJECT(6,APP_RESULT_INVALID_PDU);}
 last_activity=runtime_ticks();
 if(!needed||used<needed)return APP_RESULT_SUCCESS;
 unsigned command=input.bytes[1],size=needed-6;
 if(u16(input.bytes+4)!=crc(0xffff,input.bytes+6,size)){used=needed=0;fail(command);return APP_RESULT_SUCCESS;}
 used=needed=0;(void)UPDATE_EXECUTE(command,input.bytes+6,size,post);return APP_RESULT_SUCCESS;
}
#if PWNRING_UPDATE_ADMISSION_DIAGNOSTIC
static T_APP_RESULT write_value(uint8_t conn,T_SERVER_ID service,uint16_t index,T_WRITE_TYPE type,uint16_t n,uint8_t *p,P_FUN_WRITE_IND_POST_PROC *post){
 uint32_t mask=runtime_irq_lock();update_write_depth++;int first=!update_write_diag.entered;
 if(first){
  update_write_diag.args=(uint32_t)conn|((uint32_t)service<<8)|((uint32_t)index<<16);
  update_write_diag.shape=(uint32_t)n|((uint32_t)(p!=0)<<16)|((uint32_t)(post!=0)<<17);update_write_diag.type=(uint32_t)type;
  update_write_diag.result=UINT32_MAX;update_write_diag.state=1;update_write_diag.phase=(uint32_t)phase|((uint32_t)update_gate<<16)|((uint32_t)subscribed<<18);update_write_diag.entered=1;
 }
 runtime_irq_unlock(mask);
 T_APP_RESULT result=write_value_body(conn,service,index,type,n,p,post);
 mask=runtime_irq_lock();
 if(first){update_write_diag.result=(uint32_t)result;update_write_diag.phase|=((uint32_t)phase<<8)|((uint32_t)update_gate<<17)|((uint32_t)subscribed<<19);update_write_diag.state|=2u;}
 update_write_depth--;runtime_irq_unlock(mask);return result;
}
#endif
static void subscription_changed(uint8_t conn,T_SERVER_ID service,uint16_t index,uint16_t bits){
 /* Subscription can precede owner authentication; every write still requires it. */
 struct pwn_owned_link current;if(service!=service_id||index!=5||!pwn_owned_link_snapshot(conn,&current))return;
 if(pwn_owned_update_busy()&&(!same(&source,&current)||bits!=1)){phase=FAILED;subscribed=0;return;}
 subscription=current;subscribed=bits==1;
}
int pwn_owned_update_service_init(void){
 static uint8_t uuid[16]={0xc7,0x5d,0x2a,1,0xe3,0x65,0x26,0xaf,0x47,0x4e,0x11,0xd7,0x28,0xf7,0x5b,0xde};
#define OTA_UUID(value) 0xc7,0x5d,0x2a,1,0xe3,0x65,0x26,0xaf,0x47,0x4e,0x11,0xd7,value,0xf7,0x5b,0xde
 static const T_ATTRIB_APPL attrs[]={
  {ATTRIB_FLAG_VOID|ATTRIB_FLAG_LE,{0,0x28},16,uuid,GATT_PERM_READ},
  {ATTRIB_FLAG_VALUE_INCL,{3,0x28,GATT_CHAR_PROP_WRITE|GATT_CHAR_PROP_WRITE_NO_RSP},1,0,GATT_PERM_READ},
  {ATTRIB_FLAG_VALUE_APPL|ATTRIB_FLAG_UUID_128BIT,{OTA_UUID(0x2a)},0,0,GATT_PERM_WRITE},
  {ATTRIB_FLAG_VALUE_INCL,{3,0x28,GATT_CHAR_PROP_NOTIFY},1,0,GATT_PERM_READ},
  {ATTRIB_FLAG_VALUE_APPL|ATTRIB_FLAG_UUID_128BIT,{OTA_UUID(0x29)},0,0,GATT_PERM_NONE},
  {ATTRIB_FLAG_VALUE_INCL|ATTRIB_FLAG_CCCD_APPL,{2,0x29,0,0},2,0,GATT_PERM_READ|GATT_PERM_WRITE}};
 static const T_FUN_GATT_SERVICE_CBS callbacks={0,write_value,subscription_changed};
 if(initialized){DBG_DIRECT("PWNDIAG06 UPDATE reject=initialized");return 0;}
 int context=pwn_owned_setup_context();DBG_DIRECT("PWNDIAG06 UPDATE context=%x",(unsigned)context);if(!context)return 0;initialized=1;
 DBG_DIRECT("PWNDIAG06 UPDATE add begin");bool added=server_add_service(&service_id,(uint8_t *)attrs,sizeof(attrs),callbacks);
 DBG_DIRECT("PWNDIAG06 UPDATE add ok=%x id=%x",(unsigned)added,(unsigned)service_id);return added&&service_id!=255;
}
