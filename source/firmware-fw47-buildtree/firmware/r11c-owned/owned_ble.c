#include "owned_ble.h"
#include "../../analysis/r11c-1304-stock/runtime-port/hid_runtime.h"
#include "runtime_bridge.h"
#include "gap.h"
#include "gap_le.h"
#include "gap_conn_le.h"
#include "gap_msg.h"
#include "gap_adv.h"
#include "os_task.h"
#include "owned_memory.h"
#include "owned_boot.h"
#if PWNRING_FAILURE_SITE_DIAGNOSTIC
#include "trace.h"
#endif
_Static_assert(GAP_MSG_LE_CONN_STATE_CHANGE==2&&GAP_MSG_LE_AUTHEN_STATE_CHANGE==5&&GAP_MSG_LE_BOND_JUST_WORK==10,"Portable event identifiers");
_Static_assert(GAP_CONN_STATE_CONNECTED==2&&GAP_CONN_STATE_DISCONNECTED==0,"Portable lifecycle states");
static struct pwn_owned_link source;
static void *app_task;
static uint8_t setup,active,app_conn=255,app_link,stack_seen,registered,ready_queued,ready_sent;
static uint8_t adv_restart_pending;
static uint32_t adv_restart_epoch;
static volatile uint8_t failed;
static unsigned exception(void){
#if defined(__arm__) && defined(__thumb__)
 uint32_t value,mask;__asm volatile("mrs %0, ipsr":"=r"(value));__asm volatile("mrs %0, primask":"=r"(mask));return value|mask;
#elif defined(PWNRING_OWNED_HOST_TEST)
 extern uint32_t pwn_owned_host_context_flags;return pwn_owned_host_context_flags;
#else
#error Owned application requires ARM or an explicit host fixture
#endif
}
int pwn_owned_app_context(void){void *current=0;return app_task&&!exception()&&os_task_handle_get(&current)&&current==app_task;}
/* Only the owned main's bounded pre-scheduler scope may retain PRIMASK=1. */
static int startup_setup_context(void){
 uint32_t ipsr,control;
#if defined(__arm__) && defined(__thumb__)
 __asm volatile("mrs %0, ipsr":"=r"(ipsr));__asm volatile("mrs %0, control":"=r"(control));
#elif defined(PWNRING_OWNED_HOST_TEST)
 /* Merged host flags cannot distinguish a masked thread; keep that model strict. */
 extern uint32_t pwn_owned_host_context_flags;ipsr=pwn_owned_host_context_flags;control=0;
#else
#error Owned setup requires ARM or an explicit host fixture
#endif
 return pwn_owned_startup_phase==PWN_OWNED_STORAGE_READY&&!app_task&&!ipsr&&!(control&3u);
}
int pwn_owned_setup_context(void){return (setup&&startup_setup_context())||pwn_owned_app_context();}
void pwn_owned_begin_setup(void){setup=(uint8_t)startup_setup_context();}
void pwn_owned_end_setup(void){setup=0;}
void pwn_owned_task_ready(void *handle){app_task=handle;}
#if PWNRING_FAILURE_SITE_DIAGNOSTIC
/* Fixed metadata FIFO: drop new entries on overflow; never emit inside a GAP callback. */
struct auth_diag_record {uint32_t seq,kind,conn,epoch,a,b,c,d,e,f;};
static struct auth_diag_record auth_diag_records[16];
static uint32_t auth_diag_sequence,auth_diag_dropped,auth_diag_callback_depth;
static uint8_t auth_diag_head,auth_diag_count;
static uint32_t auth_diag_capture(struct auth_diag_record record){
 uint32_t mask=runtime_irq_lock();
 if(auth_diag_count==16||auth_diag_sequence==UINT32_MAX){if(auth_diag_dropped!=UINT32_MAX)auth_diag_dropped++;runtime_irq_unlock(mask);return 0;}
 record.seq=++auth_diag_sequence;
 auth_diag_records[(auth_diag_head+auth_diag_count)&15]=record;auth_diag_count++;
 runtime_irq_unlock(mask);return record.seq;
}
static void auth_diag_forwarded(uint32_t seq,unsigned result){
 if(!seq)return;
 uint32_t mask=runtime_irq_lock();
 for(unsigned i=0;i<auth_diag_count;i++){struct auth_diag_record *r=&auth_diag_records[(auth_diag_head+i)&15];if(r->seq==seq){r->d=result;break;}}
 runtime_irq_unlock(mask);
}
void pwn_owned_auth_request_note(unsigned conn,uint32_t epoch,unsigned cause){
 struct auth_diag_record record={0,1,conn,epoch,cause,runtime_current_epoch(),0,0,0,0};(void)auth_diag_capture(record);
}
void pwn_owned_auth_status_note(unsigned conn,uint32_t epoch,unsigned cause,unsigned level,unsigned raw_match,unsigned owner_match,uint32_t generation,unsigned flags){
 struct auth_diag_record record={0,3,conn,epoch,cause,level,raw_match,owner_match,generation,flags};(void)auth_diag_capture(record);
}
void pwn_owned_auth_policy_note(unsigned conn,uint32_t epoch,unsigned event,unsigned state,unsigned cause,uint32_t supplied,uint32_t before_generation,uint32_t after_generation,unsigned before_bits,unsigned after_bits,unsigned result){
 struct auth_diag_record record={0,4,conn,epoch,event|(state<<16),cause,before_generation,after_generation,before_bits|(after_bits<<8)|(result<<16),supplied};(void)auth_diag_capture(record);
}
static uint32_t auth_diag_observe(const T_IO_MSG *message){
 if(!message||message->type!=IO_MSG_TYPE_BT_STATUS||
    (message->subtype!=GAP_MSG_LE_AUTHEN_STATE_CHANGE&&message->subtype!=GAP_MSG_LE_CONN_STATE_CHANGE&&message->subtype!=GAP_MSG_LE_DEV_STATE_CHANGE))return 0;
 T_LE_GAP_MSG data;pwn_copy(&data,&message->u.param,sizeof(data));
 unsigned flags=(pwn_owned_app_context()?1u:0u)|(failed?2u:0u)|(active?4u:0u);
 if(message->subtype==GAP_MSG_LE_CONN_STATE_CHANGE){
  struct auth_diag_record record={0,5,data.msg_data.gap_conn_state_change.conn_id,runtime_current_epoch(),data.msg_data.gap_conn_state_change.new_state,data.msg_data.gap_conn_state_change.disc_cause,active?source.conn:255,source.epoch,flags,0};
  return auth_diag_capture(record);
 }
 if(message->subtype==GAP_MSG_LE_DEV_STATE_CHANGE){
  T_GAP_DEV_STATE state=data.msg_data.gap_dev_state_change.new_state;
  struct auth_diag_record record={0,6,active?source.conn:255,runtime_current_epoch(),state.gap_init_state,state.gap_adv_state,state.gap_adv_sub_state,state.gap_scan_state|((unsigned)state.gap_conn_state<<8),data.msg_data.gap_dev_state_change.cause,flags};
  return auth_diag_capture(record);
 }
 struct auth_diag_record record={0,2,data.msg_data.gap_authen_state.conn_id,runtime_current_epoch(),data.msg_data.gap_authen_state.new_state,data.msg_data.gap_authen_state.status,active?source.conn:255,0,flags,0};
 return auth_diag_capture(record);
}
static void auth_diag_poll(void){
 if(auth_diag_callback_depth||!pwn_owned_app_context())return;
 uint32_t mask=runtime_irq_lock(),dropped=auth_diag_dropped,queued=auth_diag_count;auth_diag_dropped=0;runtime_irq_unlock(mask);
 if(dropped)DBG_DIRECT("PWNDIAG12 OBS dropped=%x queued=%x",dropped,queued);
 for(unsigned budget=0;budget<4;budget++){
  struct auth_diag_record r;mask=runtime_irq_lock();
  if(!auth_diag_count){runtime_irq_unlock(mask);return;}
  r=auth_diag_records[auth_diag_head];auth_diag_head=(auth_diag_head+1)&15;auth_diag_count--;runtime_irq_unlock(mask);
  DBG_DIRECT("PWNDIAG12 OBS seq=%x kind=%x",r.seq,r.kind);
  DBG_DIRECT("PWNDIAG12 OBS conn=%x epoch=%x",r.conn,r.epoch);
  if(r.kind==1){DBG_DIRECT("PWNDIAG12 REQ cause=%x current_epoch=%x",r.a,r.b);}
  else if(r.kind==2){
   DBG_DIRECT("PWNDIAG12 EVT state=%x cause=%x",r.a,r.b);
   DBG_DIRECT("PWNDIAG12 EVT current=%x forwarded=%x",r.c,r.d);
   DBG_DIRECT("PWNDIAG12 EVT context_flags=%x reserved=%x",r.e,r.f);
  }else if(r.kind==3){
   DBG_DIRECT("PWNDIAG12 STATUS cause=%x level=%x",r.a,r.b);
   DBG_DIRECT("PWNDIAG12 STATUS raw_match=%x owner_match=%x",r.c,r.d);
   DBG_DIRECT("PWNDIAG12 STATUS generation=%x flags=%x",r.e,r.f);
  }else if(r.kind==4){
   DBG_DIRECT("PWNDIAG12 CONSUME event=%x state=%x",r.a&0xffffu,r.a>>16);
   DBG_DIRECT("PWNDIAG12 CONSUME cause=%x generation=%x",r.b,r.c);
   DBG_DIRECT("PWNDIAG12 CONSUME supplied=%x after_generation=%x",r.f,r.d);
   DBG_DIRECT("PWNDIAG12 CONSUME before=%x after=%x",r.e&0xffu,(r.e>>8)&0xffu);
   DBG_DIRECT("PWNDIAG12 CONSUME result=%x reserved=%x",r.e>>16,0u);
  }else if(r.kind==5){
   DBG_DIRECT("PWNDIAG12 CONN state=%x cause=%x",r.a,r.b);
   DBG_DIRECT("PWNDIAG12 CONN current=%x source_epoch=%x",r.c,r.d);
   DBG_DIRECT("PWNDIAG12 CONN context_flags=%x reserved=%x",r.e,r.f);
  }else if(r.kind==6){
   DBG_DIRECT("PWNDIAG12 DEV init=%x adv=%x",r.a,r.b);
   DBG_DIRECT("PWNDIAG12 DEV sub=%x scan=%x",r.c,r.d&0xffu);
   DBG_DIRECT("PWNDIAG12 DEV conn=%x cause=%x",r.d>>8,r.e);
   DBG_DIRECT("PWNDIAG12 DEV context_flags=%x reserved=%x",r.f,0u);
  }
 }
}
struct adv_failure_record {uint32_t present,cause,was_active,conn,disconnect,known,state;};
static struct adv_failure_record pending_adv;
struct failure_record {uint32_t source,line,ipsr,primask,control;struct adv_failure_record adv;};
static uint8_t last_adv_known,last_adv_state;
static volatile struct failure_record first_failure;
static uint8_t failure_reported;
static void capture_failure(unsigned source_id,unsigned line,const struct adv_failure_record *adv){
 uint32_t ipsr,primask,control;
#if defined(__arm__) && defined(__thumb__)
 __asm volatile("mrs %0, ipsr":"=r"(ipsr));__asm volatile("mrs %0, primask":"=r"(primask));__asm volatile("mrs %0, control":"=r"(control));
#elif defined(PWNRING_OWNED_HOST_TEST)
 extern uint32_t pwn_owned_host_failure_ipsr,pwn_owned_host_failure_primask,pwn_owned_host_failure_control;
 ipsr=pwn_owned_host_failure_ipsr;primask=pwn_owned_host_failure_primask;control=pwn_owned_host_failure_control;
#endif
 uint32_t mask=runtime_irq_lock();
 if(!failed){first_failure.source=source_id;first_failure.line=line;first_failure.ipsr=ipsr;first_failure.primask=primask;first_failure.control=control;first_failure.adv.present=0;
  if(adv){first_failure.adv.present=adv->present;first_failure.adv.cause=adv->cause;first_failure.adv.was_active=adv->was_active;first_failure.adv.conn=adv->conn;first_failure.adv.disconnect=adv->disconnect;first_failure.adv.known=adv->known;first_failure.adv.state=adv->state;}
 }
 failed=1;runtime_irq_unlock(mask);
}
void pwn_owned_fail_at(unsigned source_id,unsigned line){capture_failure(source_id,line,0);}
void pwn_owned_fail(void){pwn_owned_fail_at(PWN_FAILURE_UNKNOWN,0);}
void pwn_owned_failure_report(void){
 if(!pwn_owned_app_context())return;
 struct failure_record saved;uint32_t mask=runtime_irq_lock();
 if(!failed||failure_reported){runtime_irq_unlock(mask);return;}
 saved.source=first_failure.source;saved.line=first_failure.line;saved.ipsr=first_failure.ipsr;saved.primask=first_failure.primask;saved.control=first_failure.control;
 saved.adv.present=first_failure.adv.present;saved.adv.cause=first_failure.adv.cause;saved.adv.was_active=first_failure.adv.was_active;saved.adv.conn=first_failure.adv.conn;saved.adv.disconnect=first_failure.adv.disconnect;saved.adv.known=first_failure.adv.known;saved.adv.state=first_failure.adv.state;
 failure_reported=1;runtime_irq_unlock(mask);
 DBG_DIRECT("PWNDIAG09 FAIL source=%x line=%x",saved.source,saved.line);
 DBG_DIRECT("PWNDIAG09 FAIL ipsr=%x primask=%x",saved.ipsr,saved.primask);
 DBG_DIRECT("PWNDIAG09 FAIL control=%x",saved.control);
 if(saved.adv.present){
  DBG_DIRECT("PWNDIAG10 ADV cause=%x active=%x",saved.adv.cause,saved.adv.was_active);
  DBG_DIRECT("PWNDIAG10 ADV conn=%x disc=%x",saved.adv.conn,saved.adv.disconnect);
  DBG_DIRECT("PWNDIAG10 ADV known=%x state=%x",saved.adv.known,saved.adv.state);
 }
}
#else
void pwn_owned_fail(void){failed=1;}
#endif
int pwn_owned_failed(void){return failed!=0;}
int pwn_owned_stack_ready(void){return pwn_owned_app_context()&&ready_sent&&!failed;}
int pwn_owned_link_snapshot(unsigned conn,struct pwn_owned_link *out){
 if(!out||!pwn_owned_app_context()||failed||!active||conn!=source.conn||!source.epoch||source.epoch!=runtime_current_epoch())return 0;
 *out=source;return 1;
}
unsigned runtime_connection(void){return app_conn;}
unsigned runtime_link(void){return app_link;}
void runtime_stock_gap(const uint8_t message[8]){
 if(!pwn_owned_app_context()||!message||message[2]!=GAP_MSG_LE_CONN_STATE_CHANGE||message[3])return;
 if(message[5]==GAP_CONN_STATE_CONNECTED&&active&&message[4]==source.conn){app_conn=source.conn;app_link=2;}
 else if(message[5]==GAP_CONN_STATE_DISCONNECTED){app_conn=255;app_link=0;}
}
void runtime_disconnect(unsigned conn){if(pwn_owned_app_context()&&conn<255)(void)le_disconnect((uint8_t)conn);}
static void ready(void){
 if(ready_queued||!stack_seen||!registered||failed)return;
 uint8_t actual[6]={0};
 if(gap_get_param(GAP_PARAM_BD_ADDR,actual)!=GAP_CAUSE_SUCCESS){PWN_OWNED_FAIL(PWN_FAILURE_BLE);return;}
 struct runtime_event event={0};event.kind=RUNTIME_STACK_READY;event.epoch=runtime_current_epoch();event.cause=1;
 if(event_queue_push(&runtime_event_queue_storage,&event)!=EVENT_COPIED){PWN_OWNED_FAIL(PWN_FAILURE_BLE);return;}
 ready_queued=1;
}
void pwn_owned_ready_poll(void){
#if PWNRING_FAILURE_SITE_DIAGNOSTIC
 auth_diag_poll();
#endif
 if(!pwn_owned_app_context()||failed||!ready_queued||(ready_sent&&!adv_restart_pending))return;
 if(ready_sent&&(active||adv_restart_epoch!=runtime_current_epoch())){adv_restart_pending=0;return;}
 struct orbit_runtime *runtime=orbit_runtime_state();
 if(!runtime||!runtime->operational||!runtime->security.stack_ready){PWN_OWNED_FAIL(PWN_FAILURE_BLE);return;}
 if(ready_sent){
  if(runtime->epoch!=adv_restart_epoch||runtime_connection()!=255||runtime_link()||runtime->connection_valid||runtime->security.conn!=255)return;
  /* The direct GAP callback must return and its queued disconnect must settle first. */
  adv_restart_pending=0;
#if PWNRING_FAILURE_SITE_DIAGNOSTIC
  struct adv_failure_record adv=pending_adv;
  adv.known=last_adv_known;adv.state=last_adv_known?last_adv_state:0xffu;
#endif
  T_GAP_CAUSE cause=le_adv_start();
#if PWNRING_FAILURE_SITE_DIAGNOSTIC
  if(cause!=GAP_CAUSE_SUCCESS){adv.cause=cause;capture_failure(PWN_FAILURE_BLE,__LINE__,&adv);}
  DBG_DIRECT("PWNDIAG11 ADV restart cause=%x",(unsigned)cause);
#else
  if(cause!=GAP_CAUSE_SUCCESS)PWN_OWNED_FAIL(PWN_FAILURE_BLE);
#endif
  return;
 }
 if(le_adv_start()!=GAP_CAUSE_SUCCESS){PWN_OWNED_FAIL(PWN_FAILURE_BLE);return;}ready_sent=1;
}
void pwn_owned_registration_complete(int success){if(!pwn_owned_app_context())return;if(!success)PWN_OWNED_FAIL(PWN_FAILURE_BLE);else{registered=1;ready();}}
static void connection(const T_GAP_CONN_STATE_CHANGE *event){
 if(!ready_sent){PWN_OWNED_FAIL(PWN_FAILURE_BLE);return;}
 uint8_t message[8]={0,0,GAP_MSG_LE_CONN_STATE_CHANGE,0,event->conn_id,event->new_state,0,0};
 message[6]=(uint8_t)event->disc_cause;message[7]=(uint8_t)(event->disc_cause>>8);
 uint32_t previous=runtime_current_epoch(),next=previous;uint8_t peer[7]={0};
 if(event->new_state!=GAP_CONN_STATE_CONNECTED&&event->new_state!=GAP_CONN_STATE_DISCONNECTED)return;
 if(event->new_state==GAP_CONN_STATE_CONNECTED){
  if(active||!le_get_conn_addr(event->conn_id,peer,peer+6)||peer[6]>3){PWN_OWNED_FAIL(PWN_FAILURE_BLE);return;}
 }else if(active&&source.conn!=event->conn_id){PWN_OWNED_FAIL(PWN_FAILURE_BLE);return;}
#if PWNRING_FAILURE_SITE_DIAGNOSTIC
 uint8_t was_active=active;
#endif
 active=0;pwn_owned_services_disconnected();
 enum event_queue_result result=qring_runtime_lifecycle_produce(message,previous,event->new_state==GAP_CONN_STATE_CONNECTED?peer:0,&next);
 if(result!=EVENT_COPIED){PWN_OWNED_FAIL(PWN_FAILURE_BLE);return;}
 if(event->new_state==GAP_CONN_STATE_CONNECTED){source.epoch=next;source.conn=event->conn_id;pwn_copy(source.peer,peer,7);active=1;adv_restart_pending=0;}
 else {pwn_fill(&source,0,sizeof(source));
#if PWNRING_FAILURE_SITE_DIAGNOSTIC
  if(!adv_restart_pending){struct adv_failure_record adv={1,0,was_active,event->conn_id,event->disc_cause,0,0xffu};pending_adv=adv;}
#endif
  adv_restart_epoch=next;adv_restart_pending=1;
 }
}
void pwn_owned_gap_status(const T_IO_MSG *message){
#if PWNRING_FAILURE_SITE_DIAGNOSTIC
 uint32_t observed_auth=auth_diag_observe(message);
#endif
 if(!pwn_owned_app_context()||!message||message->type!=IO_MSG_TYPE_BT_STATUS||failed)return;
 T_LE_GAP_MSG data;_Static_assert(sizeof(data)<=sizeof(message->u.param),"SDK status copied inline");pwn_copy(&data,&message->u.param,sizeof(data));
 if(message->subtype==GAP_MSG_LE_DEV_STATE_CHANGE){
  if(data.msg_data.gap_dev_state_change.cause){PWN_OWNED_FAIL(PWN_FAILURE_BLE);return;}
#if PWNRING_FAILURE_SITE_DIAGNOSTIC
  last_adv_state=data.msg_data.gap_dev_state_change.new_state.gap_adv_state;last_adv_known=1;
#endif
  if(data.msg_data.gap_dev_state_change.new_state.gap_init_state==GAP_INIT_STATE_STACK_READY){stack_seen=1;ready();}return;
 }
 if(message->subtype==GAP_MSG_LE_CONN_STATE_CHANGE){connection(&data.msg_data.gap_conn_state_change);return;}
 if(message->subtype>=GAP_MSG_LE_AUTHEN_STATE_CHANGE&&message->subtype<=GAP_MSG_LE_BOND_JUST_WORK){
  uint8_t conn=0;pwn_copy(&conn,&data.msg_data,1);struct pwn_owned_link snapshot;
  if(!pwn_owned_link_snapshot(conn,&snapshot))return;
  uint8_t event[8]={0,0,(uint8_t)message->subtype,0,conn,0,0,0};
  if(message->subtype==GAP_MSG_LE_AUTHEN_STATE_CHANGE){event[5]=data.msg_data.gap_authen_state.new_state;event[6]=(uint8_t)data.msg_data.gap_authen_state.status;event[7]=(uint8_t)(data.msg_data.gap_authen_state.status>>8);}
#if PWNRING_FAILURE_SITE_DIAGNOSTIC
  int copied=qring_gap_produce(event,snapshot.epoch,snapshot.peer);auth_diag_forwarded(observed_auth,copied?1u:2u);
  if(!copied)PWN_OWNED_FAIL(PWN_FAILURE_BLE);
#else
  if(!qring_gap_produce(event,snapshot.epoch,snapshot.peer))PWN_OWNED_FAIL(PWN_FAILURE_BLE);
#endif
 }
}
T_APP_RESULT pwn_owned_gap_callback(uint8_t kind,void *data){
 if(!pwn_owned_app_context()){PWN_OWNED_FAIL(PWN_FAILURE_BLE);return APP_RESULT_APP_ERR;}
 if(kind==GAP_MSG_LE_GAP_STATE_MSG){const T_LE_CB_DATA *callback=data;if(!callback||!callback->p_gap_state_msg)return APP_RESULT_INVALID_PDU;
#if PWNRING_FAILURE_SITE_DIAGNOSTIC
 auth_diag_callback_depth++;
#endif
 pwn_owned_gap_status((const T_IO_MSG *)callback->p_gap_state_msg);
#if PWNRING_FAILURE_SITE_DIAGNOSTIC
 auth_diag_callback_depth--;
#endif
}
 return APP_RESULT_SUCCESS;
}
