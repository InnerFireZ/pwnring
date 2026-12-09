#define ORBIT_RUNTIME_TEST
#define ORBIT_CLOCK_TEST
#include "hid_runtime.c"
#include <assert.h>
#include <stdio.h>
#include <string.h>
struct orbit_runtime *runtime_slot;
uint32_t runtime_ticks;
uint8_t runtime_conn,runtime_link,runtime_protocol=1,runtime_brightness_on=3,runtime_brightness_off=21;
static struct orbit_runtime allocation;
static unsigned allocated,notify_count,display_count,stock_singles,stock_holds,stock_ios,stock_gaps,disconnects,indicators,restores,reports,registered;
static unsigned payload_visible;
static unsigned level=8;static uint8_t identity[7]={1};
static int alloc_ok=1,timer_ok=1,register_ok=1,enqueue_ok=1,send_ok=1,name_ok=1,restore_ok=1,pair_ok=1,identity_ok=1,display_ok=1,producer,passkey_screen;
static uint8_t ack[16],displayed[16],last_report[8];static char name[24];
static void (*timer_callback)(void *);
static uint32_t queue[128][2];static unsigned queued,consumed,token;
void *runtime_malloc(unsigned n){assert(n==sizeof(allocation));allocated++;if(!alloc_ok)return NULL;memset(&allocation,0xa5,n);return &allocation;}
int runtime_enqueue(const uint32_t *p){assert(producer);if(!enqueue_ok)return 0;assert(queued<128);memcpy(queue[queued++],p,8);return 1;}
void runtime_notify(const uint8_t *p){assert(!producer);memcpy(ack,p,16);notify_count++;}
void runtime_display(const uint8_t *p,unsigned n){assert(!producer&&n==16);memcpy(displayed,p,n);display_count++;}
void runtime_stock_single(unsigned c){assert(c==0x13);stock_singles++;}
void runtime_stock_hold(unsigned c,short a,short b){assert(c==0x12&&a==-123&&b==456);stock_holds++;}
void runtime_stock_io(uint32_t a,uint32_t b){assert(a==9&&b==10);stock_ios++;}
void runtime_stock_gap(const uint8_t *m){stock_gaps++;if(m[2]==2&&!m[5])qring_disconnected();}
int orbit_keyboard_timer_start(void **h,void (*cb)(void *),uint32_t ms){assert(ms==20&&!producer);timer_callback=cb;if(timer_ok)*h=(void*)1;return timer_ok;}
int orbit_keyboard_timer_stop(void **h){*h=NULL;return 1;}
uint8_t orbit_keyboard_register(void *cb){(void)cb;struct orbit_keyboard_state *s=orbit_keyboard_state();registered++;if(!s)return 7;s->registered=register_ok;return register_ok?7:255;}
int orbit_keyboard_send(const uint8_t p[8]){assert(!producer);if(!send_ok)return 0;memcpy(last_report,p,8);reports++;return 1;}
void orbit_keyboard_disconnected(void){struct orbit_keyboard_state *s=orbit_keyboard_state();if(s){s->subscribed=0;memset(s->last_report,0,8);}}
int orbit_device_name(const char *value){assert(!producer);if(name_ok){strncpy(name,value,23);name[23]=0;}return name_ok;}
int orbit_device_restore_name(void){assert(!producer);restores++;if(restore_ok)strcpy(name,"ORBIT_1337");return restore_ok;}
int orbit_device_execution_indicator(unsigned c,int running){assert(!producer&&c<3&&(running==0||running==1));indicators++;payload_visible=(unsigned)running;return 1;}
int orbit_device_indicator(unsigned c){return orbit_device_execution_indicator(c,0);}
int orbit_device_pairing_tick(uint32_t now){assert(!producer);if(allocation.passkey_active&&allocation.security.window){allocation.passkey_active=(uint8_t)(1+((now-allocation.passkey_started)/1500&1));return 1;}return passkey_screen;}
unsigned sec_port_level(unsigned c){(void)c;return level;}
int sec_port_identity(unsigned c,uint8_t out[7]){(void)c;memcpy(out,identity,7);return identity_ok;}
int sec_port_pairable(int enabled){assert(!producer);return !enabled||pair_ok;}
int sec_port_display_passkey(unsigned c){(void)c;assert(!producer);return display_ok;}
void sec_port_pair_reply(unsigned c,unsigned e,int accept){(void)c;(void)e;(void)accept;assert(!producer);}
void sec_port_disconnect(unsigned c){(void)c;assert(!producer);disconnects++;}
static void drain(void){while(consumed<queued){uint32_t *p=queue[consumed++];qring_io_dispatch(p[0],p[1]);}queued=consumed=0;}
static void time_step(unsigned ms){runtime_ticks+=(uint32_t)((uint64_t)ms*32768/1000);producer=1;timer_callback(NULL);producer=0;drain();}
static void physical(unsigned hold){producer=1;if(hold)qring_button_hold(0x12,-123,456);else qring_button_single(0x13);producer=0;}
static void gap(unsigned event,unsigned c,unsigned state,unsigned error){uint8_t m[8]={0,0,(uint8_t)event,0,(uint8_t)c,(uint8_t)state,(uint8_t)error,(uint8_t)(error>>8)};if(event==2){runtime_conn=(uint8_t)c;runtime_link=(uint8_t)state;}qring_gap_dispatch(m);}
static void request(unsigned op,unsigned a,unsigned b,unsigned c){uint8_t p[16]={0x72,0xf3,(uint8_t)op,0,0,(uint8_t)a,(uint8_t)b,(uint8_t)c};token++;p[3]=(uint8_t)token;p[4]=(uint8_t)(token>>8);p[15]=sum(p);qring_text_handler(p);assert(ack[15]==sum(ack));}
static void profile(uint8_t out[43]){memset(out,0,43);memcpy(out,"OHID",4);out[4]=1;out[5]=2;out[6]=1;out[7]=3;memcpy(out+8,"KEY",3);out[32]=3;out[34]=80;out[40]=1;out[42]=4;unsigned crc=0xffff;for(unsigned i=0;i<43;i++){if(i==38||i==39)continue;crc^=out[i];for(unsigned j=0;j<8;j++)crc=(crc>>1)^((crc&1)?0xa001:0);}out[38]=(uint8_t)crc;out[39]=(uint8_t)(crc>>8);}
static void upload(void){uint8_t data[43];profile(data);request(1,43,0,1);assert(!ack[5]);for(unsigned offset=0;offset<43;){unsigned n=43-offset;if(n>7)n=7;uint8_t p[16]={0x72,0xf3,2,0,0,(uint8_t)offset,0,(uint8_t)n};token++;p[3]=(uint8_t)token;p[4]=(uint8_t)(token>>8);memcpy(p+8,data+offset,n);p[15]=sum(p);qring_text_handler(p);offset+=n;assert(!ack[5]&&ack[6]==offset);}request(3,0,0,0);assert(!ack[5]&&(ack[9]&2));}
static void subscribe(void){allocation.keyboard.subscribed=1;allocation.keyboard.connection=runtime_conn;}
static void claim(void){gap(2,0,2,0);gap(5,0,1,0);request(8,0,0,0);assert(!ack[5]&&!orbit_runtime_owner(0));physical(1);assert(!orbit_runtime_owner(0));drain();assert(orbit_runtime_owner(0));}
int main(void){
 alloc_ok=0;assert(qring_hid_register(NULL)==7&&!runtime_slot);request(0,0,0,0);assert(ack[5]==5&&!ack[9]);physical(0);assert(stock_singles==1);
 alloc_ok=1;timer_ok=0;assert(qring_hid_register(NULL)==7&&!allocation.operational&&!allocation.timer_attempted);request(0,0,0,0);assert(!ack[5]&&!(ack[9]&1)&&allocation.timer_attempted);
 claim();assert(orbit_runtime_owner(0)&&!orbit_runtime_active());request(1,43,0,1);assert(ack[5]==5&&!allocation.upload.active);request(4,1,0,0);assert(ack[5]==5&&!allocation.hid.mode);
 level=3;assert(!orbit_runtime_owner(0));request(8,0,0,0);assert(ack[5]==4);level=8;
 assert(sec_open_physical_window(&allocation.security,allocation.clock.millis));allocation.passkey_active=1;allocation.passkey_started=allocation.clock.millis;unsigned old_single=stock_singles;
 physical(0);drain();assert(allocation.passkey_active==2&&stock_singles==old_single);physical(0);drain();assert(allocation.passkey_active==1&&stock_singles==old_single);
 runtime_ticks+=(uint32_t)(61u*32768);physical(0);drain();assert(!allocation.security.window&&!allocation.security.claim);
 runtime_slot=NULL;timer_ok=1;register_ok=0;assert(qring_hid_register(NULL)==255);qring_io_dispatch(9,10);assert(allocation.operational&&!allocation.keyboard.registered);claim();request(0,0,0,0);assert(!ack[5]&&!(ack[9]&1)&&ack[11]==SEC_OWNER);request(1,43,0,1);assert(ack[5]==5&&!allocation.upload.active);assert(orbit_runtime_owner(0)&&!orbit_runtime_active());
 register_ok=1;stock_ios=0;
 runtime_slot=NULL;timer_ok=1;assert(qring_hid_register(NULL)==7&&!allocation.operational&&allocation.keyboard.registered&&!allocation.timer_attempted);qring_io_dispatch(9,10);assert(allocation.operational&&allocation.timer_attempted);assert(sizeof(allocation)<3300);
 producer=1;timer_callback(NULL);timer_callback(NULL);producer=0;assert(queued==1);drain();assert(!indicators);
 qring_io_dispatch(9,10);assert(stock_ios==2);
 request(0,0,0,0);assert(!ack[5]&&(ack[9]&1)&&!ack[11]);request(8,0,0,0);assert(ack[5]==4);
 uint8_t text[16]={0x72,1,1,1,'H','E','L','L','O'};text[15]=sum(text);qring_text_handler(text);assert(!display_count);
 physical(1);drain();assert(allocation.security.window);unsigned before=indicators;passkey_screen=1;time_step(300);assert(indicators==before);passkey_screen=0;
 claim();request(0,0,0,0);uint8_t status_copy[16];memcpy(status_copy,allocation.last_request,16);assert(ack[11]==1);level=3;qring_text_handler(status_copy);assert(!ack[5]&&!ack[11]);level=8;
 request(8,0,0,0);uint8_t claim_copy[16];memcpy(claim_copy,allocation.last_request,16);assert(!ack[5]);level=3;qring_text_handler(claim_copy);assert(ack[5]==4&&!allocation.security.claim);level=8;
 qring_text_handler(text);assert(display_count==1&&displayed[2]==0x76&&displayed[3]==0x79);
 uint8_t caps[16]={0x72,0xf0,1};caps[15]=sum(caps);qring_text_handler(caps);assert(ack[5]==14&&ack[6]==5);
 upload();uint8_t commit[16];memcpy(commit,allocation.last_request,16);qring_text_handler(commit);assert(!ack[5]);
 level=3;qring_text_handler(commit);assert(ack[5]==4);level=8;
 request(4,1,0,0);assert(!ack[5]&&!strcmp(name,"KEY")&&allocation.intent&&!allocation.hid.armed);
 time_step(20);assert(!allocation.hid.armed);subscribe();before=reports;time_step(20);assert(reports==before+1&&!last_report[2]&&allocation.hid.armed&&!allocation.intent);
 physical(0);assert(!allocation.hid.running&&!payload_visible);drain();assert(allocation.hid.running);time_step(20);assert(last_report[2]==4&&payload_visible);time_step(50);assert(!last_report[2]&&payload_visible);time_step(50);assert(allocation.hid.status==HID_DONE&&!payload_visible);
 /* The same RAM payload is available for another physical press; upload/reconnect never runs it. */
 uint8_t retained[43];memcpy(retained,allocation.hid.profile,sizeof(retained));
 physical(0);drain();assert(allocation.hid.running&&allocation.hid.length==43);
 time_step(20);assert(last_report[2]==4);time_step(50);assert(!last_report[2]);time_step(50);
 assert(allocation.hid.status==HID_DONE&&!payload_visible&&!memcmp(retained,allocation.hid.profile,sizeof(retained)));
 physical(1);drain();assert(!allocation.hid.mode&&allocation.hid.length==43&&!strcmp(name,"ORBIT_1337"));time_step(20);time_step(20);assert(!allocation.hid.connected&&!disconnects);
 request(4,2,0,0);assert(!ack[5]&&allocation.owner_departing);gap(2,0,0,0);assert(allocation.hid.mode&&allocation.intent&&!allocation.owner_departing);
 physical(0);drain();assert(allocation.security.window&&!allocation.hid.running);identity[0]=2;gap(2,1,2,0);gap(6,1,0,0);gap(5,1,1,0);assert(sec_role(&allocation.security,1)==SEC_HOST);subscribe();time_step(20);assert(allocation.hid.armed&&!allocation.intent);
 gap(2,1,0,0);assert(!allocation.hid.mode&&!allocation.intent&&allocation.hid.length==43);gap(2,1,2,0);gap(5,1,1,0);subscribe();time_step(20);assert(!allocation.hid.armed);
 gap(2,1,0,0);identity[0]=1;gap(2,0,2,0);gap(5,0,1,0);request(4,1,0,0);subscribe();time_step(20);assert(allocation.hid.armed);level=3;time_step(20);assert(!allocation.hid.mode&&!allocation.intent&&disconnects==1);level=8;gap(2,0,0,0);
 gap(2,0,2,0);gap(5,0,1,0);request(4,1,0,0);subscribe();send_ok=0;time_step(20);time_step(2100);assert(allocation.hid.status==HID_ERROR&&disconnects==2&&!payload_visible);send_ok=1;gap(2,0,0,0);
 gap(2,0,2,0);gap(5,0,1,0);request(4,1,0,0);subscribe();time_step(20);assert(allocation.hid.armed);enqueue_ok=0;physical(1);enqueue_ok=1;time_step(20);assert(!allocation.hid.mode&&!allocation.hid.armed&&!allocation.intent&&allocation.hid.status==HID_ERROR&&!strcmp(name,"ORBIT_1337"));
 request(6,0,0,0);time_step(20);time_step(20);name_ok=0;request(4,1,0,0);assert(ack[5]==5&&!allocation.hid.mode&&!allocation.intent);name_ok=1;
 uint8_t malformed[16]={0x72,0xf3,4,77,88,1,1};malformed[15]=sum(malformed);qring_text_handler(malformed);assert(ack[5]==2&&!allocation.hid.mode);
 request(4,1,0,0);assert(!ack[5]&&allocation.intent);gap(2,0,0,0);assert(!allocation.hid.mode&&!allocation.intent);
 gap(2,0,2,0);gap(5,0,1,0);request(1,43,0,1);assert(!ack[5]&&allocation.upload.active);request(5,0,0,0);assert(!ack[5]&&!allocation.upload.active);request(3,0,0,0);assert(ack[5]==3);
 unsigned old_display=display_count;caps[2]=4;caps[3]=1;caps[15]=sum(caps);qring_text_handler(caps);assert(!ack[3]&&allocation.legacy_mode==1);
 physical(0);drain();assert(ack[1]==0xf1&&ack[3]==1);caps[3]=2;caps[15]=sum(caps);qring_text_handler(caps);unsigned notices=notify_count;physical(0);physical(1);drain();assert(notify_count==notices&&display_count==old_display);
 caps[3]=0;caps[15]=sum(caps);qring_text_handler(caps);unsigned old_hold=stock_holds;physical(1);drain();assert(stock_holds==old_hold+1);
 upload();
 /* Every HID hold exits locally, including owner handoff, open pairing window,
  * locked buttons, armed execution and an already-sent key needing release. */
 request(4,2,0,0);assert(allocation.owner_departing);allocation.legacy_mode=2;physical(1);drain();assert(!allocation.hid.mode&&!allocation.intent&&!strcmp(name,"ORBIT_1337"));time_step(20);
 request(4,2,0,0);gap(2,0,0,0);assert(allocation.hid.mode&&allocation.intent&&allocation.security.conn==255);physical(0);drain();assert(allocation.security.window&&!allocation.hid.running);allocation.security.claim=allocation.security.enrolling=1;allocation.passkey_active=1;physical(1);drain();assert(!allocation.hid.mode&&!allocation.intent&&!allocation.security.window&&!allocation.security.claim&&!allocation.security.enrolling&&!allocation.passkey_active&&!strcmp(name,"ORBIT_1337"));
 gap(2,0,2,0);gap(5,0,1,0);assert(orbit_runtime_owner(0));request(4,1,0,0);subscribe();time_step(20);assert(allocation.hid.armed);allocation.legacy_mode=2;physical(1);drain();assert(!allocation.hid.mode&&!allocation.hid.armed);time_step(20);time_step(20);
 request(4,1,0,0);subscribe();time_step(20);physical(0);drain();time_step(20);assert(allocation.hid.running&&last_report[2]==4);unsigned release_before=reports;physical(1);drain();assert(!allocation.hid.mode&&!allocation.hid.running&&!allocation.intent&&!payload_visible&&!strcmp(name,"ORBIT_1337"));time_step(20);assert(reports>release_before&&!last_report[2]);time_step(20);assert(!allocation.hid.connected&&orbit_runtime_owner(0));
 request(4,1,0,0);subscribe();time_step(20);assert(allocation.hid.armed);restore_ok=0;request(6,0,0,0);assert(ack[5]==5&&!allocation.hid.mode&&!allocation.intent);restore_ok=1;
  /* One-shot self-release: an unbound run drops the host link by itself
   * 1.2 s after DONE — the victim never has to release (FW47 gate). */
  /* One-shot self-release: an unbound (op4) run drops the host link by
   * itself 1.2 s after DONE — the victim never has to release (FW47 gate).
   * Fresh link cycle first: the previous segment leaves neutral=1. */
  gap(2,0,0,0);gap(2,0,2,0);gap(5,0,1,0);request(4,1,0,0);subscribe();time_step(20);
  assert(allocation.hid.armed&&!allocation.intent&&allocation.hid.status!=HID_ERROR);
  physical(0);drain();assert(allocation.hid.running);
  unsigned one_shot_disconnects=disconnects;
  unsigned guard=400;while(allocation.hid.status!=HID_DONE&&guard--)time_step(20);
  assert(allocation.hid.status==HID_DONE);
  time_step(1240);
  assert(!allocation.hid.mode&&!allocation.intent&&disconnects==one_shot_disconnects+1&&!strcmp(name,"ORBIT_1337")&&!payload_visible);
 printf("HID runtime PASS: %zu-byte state; serialized events, claims, exact upload, neutral/physical one-shot, single handoff, disconnect/auth/transport failures, legacy text, fail-closed OOM, authenticated degraded recovery and unconditional hold escape\n",sizeof(allocation));
 return 0;
}
