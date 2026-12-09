#include "hid_runtime.h"
#ifdef RUNTIME_WITH_PRIVATE
#include "private_store.h"
#endif
#ifdef RUNTIME_WITH_QUEUE
#include "runtime_bridge.h"
#endif
#include "../no-display-security/security_ports.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
void log_direct_app(uint32_t info,const char *format,...){(void)info;(void)format;}
int runtime_hid_transport_inhibited(void){return 0;}
static struct {uint32_t before;struct runtime_anchor anchor;uint32_t after;} area;
#ifdef RUNTIME_WITH_PRIVATE
static struct pwn_private_store private_pool;
#define allocation private_pool.state
#else
static struct orbit_runtime allocation;
#endif
#ifndef RUNTIME_WITH_QUEUE
static struct runtime_event queue[256];static unsigned queued,consumed;
#else
static int wake_ok;
int runtime_queue_wakeup_request(void){return wake_ok;}
#endif
static struct runtime_gatt_callbacks callbacks;
static uint32_t latest,ticks,pair_token,dispatch_epoch;static unsigned conn,link_value,level,token;
static uint8_t peer[7],identity[7],ack[16],display[16],last_report[8];
static unsigned allocations,registered,notices,reports,keys,auth_requests,forgets,bond_backups,bond_restores,context_reads,stock_uart_calls,stock_ota_calls,stock_buttons,disconnects;
static int producer,alloc_ok,timer_ok,register_ok,enqueue_ok,send_ok,restore_ok,name_ok,identity_ok,fault,pair_pending,pair_cached,pair_active,pair_requirements,accepted;
static int app_connect_pending,change_peer_on_stock_connect;
static unsigned stock_connects,tick_reads;
#ifndef RUNTIME_TEST_FREQUENCY
#define RUNTIME_TEST_FREQUENCY 32768
#endif
static unsigned test_frequency;
static char name[24];
#ifdef RUNTIME_WITH_PRIVATE
struct pwn_private_store *runtime_private_store_port(void){return alloc_ok?&private_pool:0;}
#else
struct runtime_anchor *runtime_anchor_port(void){return &area.anchor;}
void *runtime_malloc(unsigned n){assert(!producer&&n==sizeof(allocation));allocations++;if(!alloc_ok)return NULL;memset(&allocation,0xa5,n);return &allocation;}
void runtime_free(void *p){assert(p==&allocation);}
#endif
#ifndef RUNTIME_WITH_QUEUE
uint32_t runtime_current_epoch(void){return latest;}
#endif
uint32_t runtime_ticks(void){tick_reads++;return ticks;}
unsigned runtime_frequency(void){return test_frequency;}
unsigned runtime_connection(void){return app_connect_pending?255:conn;}
unsigned runtime_link(void){return app_connect_pending?0:link_value;}
unsigned runtime_brightness_on(void){return 3;}
unsigned runtime_brightness_off(void){return 21;}
uint32_t runtime_irq_lock(void){return 0;}
void runtime_irq_unlock(uint32_t m){(void)m;}
#ifndef RUNTIME_WITH_QUEUE
int runtime_enqueue_event(const struct runtime_event *e){assert(producer);if(!enqueue_ok)return 0;assert(queued<256);queue[queued++]=*e;return 1;}
void runtime_mark_queue_fault(void){assert(producer);fault=1;}
int runtime_take_queue_fault(void){int v=fault;fault=0;return v;}
#endif
int runtime_timer_start(void **h,void (*cb)(void *),uint32_t ms){assert(!producer&&ms==20);(void)cb;if(timer_ok)*h=(void*)1;return timer_ok;}
void runtime_notify(const uint8_t p[16]){assert(!producer);memcpy(ack,p,16);notices++;}
void runtime_display(const uint8_t *p,unsigned n){assert(!producer&&n==16);memcpy(display,p,16);}
void runtime_stock_single(unsigned c){assert(!producer&&c==0x13);stock_buttons++;}
void runtime_stock_hold(unsigned c,short a,short b){assert(!producer&&c==0x12&&a==-123&&b==456);stock_buttons++;}
void runtime_stock_gap(const uint8_t m[8]){assert(!producer);if(m[2]==2&&m[5]==2){stock_connects++;app_connect_pending=0;if(change_peer_on_stock_connect)peer[0]^=1;}}
int runtime_name_apply(const char *v){assert(!producer);strncpy(name,v,23);name[23]=0;return name_ok;}
int runtime_name_restore(void){assert(!producer);if(restore_ok)strcpy(name,"R11C_1304");return restore_ok;}
void runtime_disconnect(unsigned c){assert(!producer&&c==conn);disconnects++;}
uint8_t runtime_server_register(uint8_t *id,const uint8_t *a,uint16_t n,struct runtime_gatt_callbacks cb){assert(!producer&&n==308&&a[6*28+24]==0x80&&a[8*28+24]==8&&a[9*28+24]==0x88);registered++;callbacks=cb;*id=7;return register_ok;}
uint8_t runtime_server_send(uint8_t c,uint8_t id,uint16_t i,const uint8_t *p,uint16_t n,uint32_t f){assert(!producer&&c==conn&&id==7&&i==8&&n==8&&f==1);if(!send_ok)return 0;memcpy(last_report,p,8);reports++;if(p[2])keys++;return 1;}
uint32_t runtime_stock_uart(uint8_t c,uint8_t s,uint16_t i,uint32_t t,uint16_t n,uint8_t *p,runtime_post_cb *x){(void)c;(void)s;(void)i;(void)t;(void)n;(void)p;(void)x;stock_uart_calls++;return 27;}
uint32_t runtime_stock_ota(uint8_t c,uint8_t s,uint16_t i,uint32_t t,uint16_t n,uint8_t *p,runtime_post_cb *x){(void)c;(void)s;(void)i;(void)t;(void)n;(void)p;(void)x;stock_ota_calls++;return 28;}
unsigned sec_hal_gap_set(unsigned p,unsigned n,const void *v){assert(!producer);if(p==0x202){assert(n==1);pair_cached=*(const uint8_t*)v;}else if(p==0x203){assert(n==2&&*(const uint16_t*)v<=1);pair_requirements=*(const uint16_t*)v;}else if(p==0x204)assert(n==1&&*(const uint8_t*)v==3);else assert(p==0x205);return 0;}
unsigned sec_hal_bond_set(unsigned p,unsigned n,const void *v){assert(!producer);if(p==0x214)assert(n==2&&*(const uint16_t*)v==(unsigned)pair_requirements);else assert((p==0x212||p==0x213)&&n==1&&!*(const uint8_t*)v);return 0;}
unsigned sec_hal_get_level(unsigned c,uint8_t *out){assert(c==conn);*out=(uint8_t)level;return 0;}
int sec_hal_resolved_identity(unsigned c,uint8_t out[7]){assert(c==conn);if(!identity_ok)return 0;memcpy(out,identity,7);return 1;}
int sec_hal_link_context(unsigned c,uint8_t out[7]){assert(c==conn);
#ifndef RUNTIME_WITH_QUEUE
if(!producer)assert(dispatch_epoch==latest);
#endif
context_reads++;memcpy(out,peer,7);return 1;}
unsigned sec_hal_pair_reply(unsigned c,unsigned e,unsigned result){assert(!producer&&c==conn&&e>=6&&e<=10);accepted=result==1;return 0;}
int sec_port_authenticate(unsigned c){assert(!producer&&c==conn);auth_requests++;return 1;}
int sec_port_forget_peer(unsigned c){assert(!producer&&c==conn);forgets++;return 1;}
int sec_port_backup_owner(unsigned c){assert(!producer&&c==conn);bond_backups++;return 1;}
int sec_port_restore_owner(void){assert(!producer);bond_restores++;return 1;}
enum pair_result sec_port_apply_pairable(uint32_t t){assert(!producer&&!pair_pending);pair_pending=1;pair_token=t;return PAIR_PENDING;}
static uint8_t checksum(const uint8_t p[16]){uint8_t s=0;for(unsigned i=0;i<15;i++)s+=p[i];return s;}
#ifdef RUNTIME_WITH_QUEUE
static void drain(void){unsigned budget=1000;while(qring_runtime_dispatch_queued())assert(budget--);}
#else
static void drain(void){unsigned budget=1000;while(consumed<queued){assert(budget--);struct runtime_event e=queue[consumed++];dispatch_epoch=e.epoch;qring_runtime_dispatch(&e);}queued=consumed=0;}
#endif
static void signal(unsigned kind,uint32_t value,int ok){producer=1;assert(qring_signal_produce(kind,latest,value,ok));producer=0;drain();}
static void finish_pair(void){unsigned budget=8;while(pair_pending){assert(budget--);uint32_t t=pair_token;pair_pending=0;pair_active=pair_cached;signal(RUNTIME_PAIR_APPLIED,t,1);}}
static void step(unsigned ms){ticks+=(uint32_t)(((uint64_t)ms*test_frequency+999)/1000);signal(RUNTIME_TICK,0,0);}
static void physical(int hold){step(2);producer=1;assert(qring_button_produce(hold,hold?0x12:0x13,-123,456,latest,allocation.clock.millis));producer=0;drain();}
static void gap(unsigned event,unsigned phase,unsigned error){uint8_t m[8]={0,0,(uint8_t)event,0,(uint8_t)conn,(uint8_t)phase,(uint8_t)error,(uint8_t)(error>>8)};producer=1;assert(qring_gap_produce(m,latest,peer));producer=0;drain();}
#ifdef RUNTIME_WITH_QUEUE
static void lifecycle(unsigned state){uint8_t m[8]={0,0,2,0,(uint8_t)conn,(uint8_t)state};producer=1;assert(qring_runtime_lifecycle_produce(m,latest,peer,&latest)==EVENT_COPIED);producer=0;}
static void connect_peer(unsigned c,unsigned id,unsigned raw,int consume){conn=c;link_value=2;identity[0]=(uint8_t)id;peer[0]=(uint8_t)raw;lifecycle(2);if(consume)drain();}
static void disconnected(void){link_value=0;lifecycle(0);drain();finish_pair();}
#else
static void connect_peer(unsigned c,unsigned id,unsigned raw,int consume){latest++;conn=c;link_value=2;identity[0]=(uint8_t)id;peer[0]=(uint8_t)raw;uint8_t m[8]={0,0,2,0,(uint8_t)c,2};producer=1;assert(qring_gap_produce(m,latest,peer));producer=0;if(consume)drain();}
static void disconnected(void){latest++;link_value=0;gap(2,0,0);finish_pair();}
#endif
static void request(unsigned op,unsigned a,unsigned b,unsigned c){uint8_t p[16]={0x72,0xf3,(uint8_t)op,0,0,(uint8_t)a,(uint8_t)b,(uint8_t)c};token++;p[3]=(uint8_t)token;p[4]=(uint8_t)(token>>8);p[15]=checksum(p);unsigned before=notices;producer=1;assert(!pwn_uart_write((uint8_t)conn,1,2,0,16,p,NULL,latest,peer));producer=0;assert(notices==before);drain();assert(notices==before+1&&ack[15]==checksum(ack));}
static void reset(void){
#ifdef RUNTIME_WITH_PRIVATE
memset(&private_pool,0,sizeof(private_pool));
#endif
memset(&area,0,sizeof(area));memset(&allocation,0,sizeof(allocation));memset(peer,0,7);memset(identity,0,7);identity[0]=1;peer[0]=99;peer[5]=0x40;peer[6]=1;
#ifdef RUNTIME_WITH_QUEUE
wake_ok=1;qring_runtime_queue_boot_init();
#else
queued=consumed=0;
#endif
latest=ticks=token=dispatch_epoch=0;conn=255;link_value=0;level=7;allocations=registered=notices=reports=keys=auth_requests=forgets=bond_backups=bond_restores=context_reads=stock_uart_calls=stock_ota_calls=stock_buttons=disconnects=0;producer=fault=pair_pending=pair_cached=accepted=0;pair_active=pair_requirements=identity_ok=1;alloc_ok=timer_ok=register_ok=enqueue_ok=send_ok=restore_ok=name_ok=1;memset(ack,0,16);memset(display,0,16);strcpy(name,"R11C_1304");
app_connect_pending=change_peer_on_stock_connect=0;stock_connects=tick_reads=0;
test_frequency=RUNTIME_TEST_FREQUENCY;
#ifdef RUNTIME_WITH_PRIVATE
assert(pwn_private_initialize(&private_pool));
#endif
}
static void initialize(void){assert(qring_hid_register(NULL)==7);signal(RUNTIME_STACK_READY,0,0);assert(allocation.security.stack_ready);}
static void claim(void){physical(1);finish_pair();assert(allocation.security.window&&pair_active&&!auth_requests);connect_peer(0,1,99,1);gap(10,0,0);assert(accepted&&!auth_requests);gap(5,1,0);assert(!orbit_runtime_owner(0));request(8,0,0,0);assert(!ack[5]&&allocation.security.claim&&!orbit_runtime_owner(0));producer=1;assert(qring_button_produce(1,0x12,-123,456,latest,allocation.claim_at));producer=0;drain();assert(!orbit_runtime_owner(0));physical(1);finish_pair();assert(orbit_runtime_owner(0)&&!allocation.security.window);}
static unsigned profile(uint8_t *p,unsigned count){unsigned n=40+count*3;memset(p,0,n);memcpy(p,"OHID",4);p[4]=1;p[5]=2;p[6]=1;p[7]=3;memcpy(p+8,"KEY",3);p[32]=(uint8_t)(count*3);p[33]=(uint8_t)(count*3>>8);uint32_t duration=count*80;p[34]=(uint8_t)duration;p[35]=(uint8_t)(duration>>8);for(unsigned i=0;i<count;i++){p[40+i*3]=1;p[42+i*3]=4;}unsigned crc=0xffff;for(unsigned i=0;i<n;i++){if(i==38||i==39)continue;crc^=p[i];for(unsigned j=0;j<8;j++)crc=(crc>>1)^((crc&1)?0xa001:0);}p[38]=(uint8_t)crc;p[39]=(uint8_t)(crc>>8);return n;}
static void upload(unsigned count){uint8_t data[ORBIT_HID_PROFILE];unsigned size=profile(data,count);request(1,size&255,size>>8,1);assert(!ack[5]);for(unsigned offset=0;offset<size;){unsigned n=size-offset;if(n>7)n=7;uint8_t p[16]={0x72,0xf3,2,0,0,(uint8_t)offset,(uint8_t)(offset>>8),(uint8_t)n};token++;p[3]=(uint8_t)token;p[4]=(uint8_t)(token>>8);memcpy(p+8,data+offset,n);p[15]=checksum(p);producer=1;assert(qring_command_produce(p,conn,latest,peer));producer=0;drain();offset+=n;assert(!ack[5]&&((unsigned)ack[6]|((unsigned)ack[7]<<8))==offset);}request(3,0,0,0);assert(!ack[5]&&allocation.hid.length==size&&!allocation.hid.running);}
static void subscribe(void){struct orbit_runtime before=allocation;producer=1;callbacks.cccd((uint8_t)conn,7,9,1);producer=0;assert(!memcmp(&before,&allocation,sizeof(before)));drain();assert(allocation.keyboard.subscribed);}
static void armed(unsigned target){request(4,target,0,0);assert(!ack[5]);finish_pair();subscribe();step(20);step(20);assert(!allocation.hid.running);if(target==1)assert(allocation.hid.armed);else assert(allocation.intent&&!allocation.hid.armed);}
static int blank(void){for(unsigned i=2;i<7;i++)if(display[i])return 0;return 1;}
int main(void){
 reset();ticks=123456789;assert(qring_hid_register(NULL)==7&&!tick_reads&&!allocation.clock.ticks);signal(RUNTIME_STACK_READY,0,0);assert(tick_reads==1&&allocation.clock.ticks==ticks);
 if(test_frequency==1000)assert(allocation.clock.millis==ticks);
 const unsigned rejected_frequencies[]={0,999,1001,32001,65535};
 for(unsigned i=0;i<sizeof(rejected_frequencies)/sizeof(rejected_frequencies[0]);i++){reset();test_frequency=rejected_frequencies[i];assert(qring_hid_register(NULL)==255&&!tick_reads&&!registered);}
#ifdef PWNRING_R11C_OS_MILLISECONDS
 const unsigned wrong_target_units[]={32000,32768};
 for(unsigned i=0;i<2;i++){reset();test_frequency=wrong_target_units[i];assert(qring_hid_register(NULL)==255&&!tick_reads&&!registered);}
#endif
 reset();initialize();claim();upload(1);name_ok=0;request(4,1,0,0);assert(ack[5]==5&&!allocation.hid.mode&&!allocation.hid.running&&!strcmp(name,"R11C_1304"));
 reset();initialize();claim();upload(1);name_ok=restore_ok=0;request(4,1,0,0);assert(ack[5]==5&&!allocation.hid.mode&&!allocation.hid.running&&allocation.hid.status==HID_ERROR);
 reset();initialize();app_connect_pending=1;connect_peer(3,1,99,1);assert(stock_connects==1&&!app_connect_pending&&allocation.connection_valid&&allocation.security.conn==3);
 reset();initialize();app_connect_pending=1;change_peer_on_stock_connect=1;connect_peer(3,1,99,1);assert(stock_connects==1&&!allocation.connection_valid&&allocation.security.conn==255);
 reset();initialize();connect_peer(3,1,99,0);
 #ifdef RUNTIME_WITH_QUEUE
 struct runtime_event rejected_connect;assert(event_queue_pop(&runtime_event_queue_storage,&rejected_connect));rejected_connect.peer[0]^=1;qring_runtime_dispatch(&rejected_connect);
 #else
 queue[0].peer[0]^=1;drain();
 #endif
 assert(!stock_connects&&!allocation.connection_valid&&allocation.security.conn==255);
#ifdef RUNTIME_WITH_PRIVATE
 reset();private_pool.anchor.cookie=0x82d065;struct pwn_private_store before=private_pool;assert(qring_hid_register(NULL)==255&&!registered&&!memcmp(&before,&private_pool,sizeof(before)));
#else
 reset();memset(&area,0xa5,sizeof(area));area.anchor.cookie=0x82d065;uint8_t before[sizeof(area)];memcpy(before,&area,sizeof(area));assert(qring_hid_register(NULL)==255&&!allocations&&!registered&&!memcmp(before,&area,sizeof(area)));
#endif
 reset();alloc_ok=0;assert(qring_hid_register(NULL)==255&&!orbit_runtime_state());connect_peer(0,1,99,1);request(0,0,0,0);assert(!ack[5]&&!ack[9]);producer=1;runtime_mark_queue_fault();producer=0;struct runtime_event queue_failure={0};queue_failure.kind=RUNTIME_FAULT;queue_failure.epoch=latest;qring_runtime_dispatch(&queue_failure);assert(!fault);request(0,0,0,0);assert(!ack[5]);assert(pwn_ota_write(0,1,2,0,1,ack,NULL)==28&&stock_ota_calls==1);uint8_t battery[16]={3};assert(pwn_uart_write(0,1,2,0,16,battery,NULL,latest,peer)==27&&stock_uart_calls==1);physical(0);assert(stock_buttons);
 reset();timer_ok=0;initialize();claim();request(0,0,0,0);assert(!ack[5]&&!(ack[9]&1)&&ack[11]==SEC_OWNER&&ack[12]==31);request(1,43,0,1);assert(ack[5]==5&&!allocation.upload.active);assert(pwn_ota_write(0,1,2,0,1,ack,NULL)==28);
 reset();register_ok=0;assert(qring_hid_register(NULL)==255);struct orbit_keyboard_state retained=allocation.keyboard;assert(qring_hid_register(NULL)==255&&registered==1&&!memcmp(&retained,&allocation.keyboard,sizeof(retained)));signal(RUNTIME_STACK_READY,0,0);claim();request(0,0,0,0);assert(!ack[5]&&!(ack[9]&1)&&ack[11]==SEC_OWNER);assert(pwn_ota_write(0,1,2,0,1,ack,NULL)==28);
 reset();initialize();retained=allocation.keyboard;assert(qring_hid_register(NULL)==7&&registered==1&&!memcmp(&retained,&allocation.keyboard,sizeof(retained)));
 reset();initialize();claim();upload(512);assert(allocation.hid.length==1576&&!reports&&!allocation.hid.running);request(1,0x29,6,1);assert(ack[5]==2);upload(1);armed(1);physical(0);assert(allocation.hid.running&&display[2]==0&&display[3]==6&&display[4]==0x4f&&display[5]==0x4f&&display[6]==7);step(20);step(50);step(50);assert(allocation.hid.status==HID_DONE&&blank());unsigned presses=keys;physical(0);assert(allocation.hid.running);step(20);step(50);step(50);assert(allocation.hid.status==HID_DONE&&keys==presses+1&&blank());
 producer=1;assert(qring_button_produce(0,0x13,0,0,latest,allocation.done_at-1));producer=0;drain();assert(allocation.hid.status==HID_DONE&&!allocation.hid.running);
 unsigned exits=disconnects;physical(1);finish_pair();step(20);step(20);assert(!allocation.hid.mode&&blank()&&!strcmp(name,"R11C_1304")&&disconnects==exits+1&&bond_backups==1&&bond_restores==1);
 reset();initialize();claim();upload(1);armed(1);physical(0);step(20);assert(last_report[2]==4);unsigned previous=reports;exits=disconnects;physical(1);finish_pair();assert(!allocation.hid.mode&&blank()&&disconnects==exits+1);step(20);step(20);assert(reports>previous&&!last_report[2]);
 reset();initialize();claim();upload(1);armed(1);physical(0);request(5,0,0,0);assert(!allocation.hid.running&&blank());physical(1);finish_pair();step(20);step(20);
 reset();initialize();claim();upload(1);armed(2);disconnected();assert(allocation.hid.mode&&allocation.intent&&!allocation.owner_departing);physical(0);finish_pair();connect_peer(1,2,77,1);gap(10,0,0);gap(5,1,0);assert(sec_role(&allocation.security,1)==SEC_NONE&&sec_guest_hid_authorized(&allocation.security,1));subscribe();step(20);step(20);assert(allocation.hid.armed&&!allocation.hid.running);exits=disconnects;physical(1);finish_pair();assert(!allocation.hid.mode&&blank()&&disconnects==exits+1);
 reset();initialize();claim();upload(1);request(7,0,0,0);assert(!ack[5]&&allocation.auto_stage==AUTO_NEXT&&allocation.hid.mode&&!disconnects);step(199);assert(!disconnects);step(1);assert(disconnects==1&&!allocation.connection_valid&&allocation.owner_departing);step(20);assert(disconnects==1&&!allocation.hid.running);disconnected();assert(pair_requirements==1);identity_ok=0;connect_peer(1,2,77,1);assert(allocation.auto_stage==AUTO_BOUND&&!auth_requests);gap(10,0,0);gap(5,1,0);assert(sec_guest_hid_authorized(&allocation.security,1));subscribe();step(20);assert(allocation.auto_stage==AUTO_RUNNING&&allocation.hid.running);step(20);step(50);step(50);assert(allocation.hid.status==HID_DONE&&disconnects==1);step(399);assert(disconnects==1&&allocation.hid.mode&&!forgets);step(1);assert(disconnects==2&&forgets==1&&!allocation.hid.mode&&allocation.auto_stage==AUTO_RETURN&&!strcmp(name,"R11C_1304"));disconnected();assert(pair_requirements==1);connect_peer(1,2,77,1);assert(disconnects==3&&allocation.auto_stage==AUTO_RETURN&&!allocation.connection_valid&&allocation.security.conn==255);disconnected();identity_ok=1;connect_peer(0,1,99,1);assert(allocation.auto_stage==AUTO_NONE&&allocation.connection_valid);gap(5,1,0);assert(sec_role(&allocation.security,0)==SEC_OWNER&&!allocation.security.admin_reconfirm);
 reset();initialize();claim();upload(1);request(7,0,0,0);step(200);assert(disconnects==1);disconnected();connect_peer(1,1,77,1);assert(disconnects==2&&allocation.auto_stage==AUTO_NEXT&&!allocation.connection_valid&&allocation.security.conn==255);disconnected();connect_peer(1,2,78,1);assert(allocation.auto_stage==AUTO_BOUND&&allocation.connection_valid&&allocation.security.conn==1);
 reset();initialize();claim();upload(1);request(7,0,0,0);disconnected();connect_peer(1,2,77,1);gap(10,0,0);gap(5,1,0);subscribe();step(20);step(20);step(50);step(50);step(400);assert(!allocation.hid.mode&&allocation.auto_stage==AUTO_RETURN);disconnected();connect_peer(0,3,88,1);assert(disconnects==2&&allocation.auto_stage==AUTO_RETURN&&!allocation.connection_valid);disconnected();physical(1);finish_pair();assert(allocation.security.window&&allocation.auto_stage==AUTO_NONE);connect_peer(0,3,88,1);request(8,0,0,0);assert(!ack[5]&&allocation.security.claim);physical(1);finish_pair();assert(orbit_runtime_owner(0)&&allocation.security.owner[0]==3&&!allocation.security.window);
 reset();initialize();claim();disconnected();connect_peer(0,4,66,1);assert(sec_role(&allocation.security,0)==SEC_NONE&&!allocation.security.admin_reconfirm);physical(1);finish_pair();assert(allocation.security.window);request(8,0,0,0);assert(!ack[5]&&allocation.security.claim);physical(1);finish_pair();assert(orbit_runtime_owner(0)&&allocation.security.owner[0]==4&&!allocation.security.window);
 reset();initialize();claim();upload(1);request(7,0,0,0);disconnected();connect_peer(1,2,77,1);assert(allocation.auto_stage==AUTO_BOUND&&!auth_requests);gap(10,0,0);gap(5,1,8);assert(forgets==1&&allocation.auto_stage==AUTO_NEXT&&allocation.hid.mode);disconnected();connect_peer(1,2,77,1);assert(allocation.auto_stage==AUTO_BOUND);gap(10,0,0);gap(5,1,0);subscribe();step(20);assert(allocation.auto_stage==AUTO_RUNNING&&allocation.hid.running);physical(1);finish_pair();assert(!allocation.hid.mode&&disconnects==1);
 reset();initialize();connect_peer(0,1,99,0);uint32_t a_epoch=latest;uint8_t auth_a[8]={0,0,5,0,0,1};producer=1;assert(qring_gap_produce(auth_a,a_epoch,peer));producer=0;uint8_t old_command[16]={0x72,0xf3,8,1};old_command[15]=checksum(old_command);producer=1;assert(qring_command_produce(old_command,0,a_epoch,peer));producer=0;connect_peer(0,2,77,0);unsigned reads=context_reads;unsigned notices_before=notices;drain();assert(context_reads>reads&&!allocation.security.auth_complete&&!allocation.security.claim&&allocation.security.conn==0&&allocation.security.link_context[0]==77&&notices==notices_before&&!auth_requests);
 reset();initialize();physical(1);finish_pair();connect_peer(0,1,99,1);gap(10,0,0);gap(5,1,0);request(8,0,0,0);assert(allocation.security.claim);producer=1;assert(qring_command_produce(old_command,0,latest,peer));producer=0;
#ifdef RUNTIME_WITH_QUEUE
connect_peer(0,2,77,0);struct runtime_event old_event;assert(event_queue_pop(&runtime_event_queue_storage,&old_event));reads=context_reads;qring_runtime_dispatch(&old_event);
#else
latest++;identity[0]=2;peer[0]=77;reads=context_reads;drain();
#endif
assert(!allocation.security.claim&&!allocation.connection_valid&&!allocation.security.auth_complete&&context_reads==reads);
 reset();initialize();claim();uint8_t copied[16]={0x72,0xf3,1,0,0,43,0,1},captured_peer[7];token++;copied[3]=(uint8_t)token;copied[4]=(uint8_t)(token>>8);copied[15]=checksum(copied);memcpy(captured_peer,peer,7);struct orbit_runtime saved=allocation;producer=1;assert(qring_command_produce(copied,conn,latest,captured_peer));producer=0;assert(!memcmp(&saved,&allocation,sizeof(saved)));memset(copied,0xee,16);memset(captured_peer,0xdd,7);drain();assert(allocation.upload.active&&allocation.upload.expected==43&&!ack[5]);request(5,0,0,0);assert(!allocation.upload.active);
 #ifdef RUNTIME_WITH_QUEUE
 reset();initialize();claim();upload(1);armed(1);
 struct runtime_event tick={0};tick.kind=RUNTIME_TICK;tick.epoch=latest;
 producer=1;assert(qring_button_produce(0,0x13,0,0,latest,allocation.clock.millis+1));producer=0;
 for(unsigned i=0;i<15;i++)assert(event_queue_push(&runtime_event_queue_storage,&tick)==EVENT_COPIED);
 assert(event_queue_push(&runtime_event_queue_storage,&tick)==EVENT_BLOCKED);assert(!allocation.hid.running);drain();
 assert(!allocation.hid.mode&&allocation.hid.status==HID_ERROR&&blank());request(0,0,0,0);assert(!ack[5]);
 assert(pwn_ota_write(0,1,2,0,1,ack,NULL)==28);
 reset();initialize();claim();upload(1);armed(1);wake_ok=0;
 producer=1;assert(qring_button_produce(0,0x13,0,0,latest,allocation.clock.millis+1));producer=0;
 assert(runtime_event_queue_storage.fault&&!allocation.hid.running);wake_ok=1;drain();
 assert(!allocation.hid.mode&&allocation.hid.status==HID_ERROR&&blank());request(0,0,0,0);assert(!ack[5]);
 assert(pwn_ota_write(0,1,2,0,1,ack,NULL)==28);
#else
 reset();initialize();claim();upload(1);armed(1);enqueue_ok=0;producer=1;assert(!qring_button_produce(0,0x13,0,0,latest,allocation.clock.millis+1));producer=0;enqueue_ok=1;request(0,0,0,0);assert(!allocation.hid.mode&&allocation.hid.status==HID_ERROR&&blank());assert(pwn_ota_write(0,1,2,0,1,ack,NULL)==28);
#endif
 printf("R11C runtime PASS: host-state=%zu; max512 RAM upload, physical repeat/LCD1337, no unknown autoauth, identity/epoch claims, copied producer queues, stale A-to-B rejection, forced handoff disconnect/guest-return rejection/owner return, cancel/hold, owner-independent stock UART/OTA fallback when keyboard allocation/registration fails\n",sizeof(allocation));
 return 0;
}
