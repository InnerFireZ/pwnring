#include "owned_app.h"
#include "board.h"
#include "owned_boot.h"
#include "owned_ble.h"
#include "owned_clock.h"
#include "owned_device.h"
#include "owned_update.h"
#include "../../analysis/r11c-1304-stock/runtime-port/hid_runtime.h"
#include "runtime_bridge.h"
#include "gap.h"
#include "gap_le.h"
#include "gap_storage_le.h"
#include "gap_adv.h"
#include "gap_msg.h"
#include "os_msg.h"
#include "os_task.h"
#include "os_timer.h"
#include "os_sched.h"
#include "otp.h"
#include "rtl876x_wdg.h"
#include "owned_memory.h"
#include "trace.h"
#include "core_cmFunc.h"
#include "os_mem.h"
_Static_assert(OTP_STRUCT_BASE+offsetof(T_OTP_CFG,appDataAddr)==0x200380,"Public RAM shadow app address");
_Static_assert(OTP_STRUCT_BASE+offsetof(T_OTP_CFG,appDataSize)==0x200384,"Public RAM shadow app size");
_Static_assert(OTP_STRUCT_BASE+offsetof(T_OTP_CFG,heapDataONSize)==0x200388,"Public RAM shadow data heap");
_Static_assert(OTP_STRUCT_BASE+offsetof(T_OTP_CFG,heapBufferONSize)==0x20038c,"Public RAM shadow buffer heap");
static void *task,*events,*io;
static void (*tick_callback)(void *);
static volatile uint8_t tick_pending,wake_failed;
static void pwn_owned_hex2(char *out,uint8_t v){static const char digits[]="0123456789ABCDEF";out[0]=digits[v>>4];out[1]=digits[v&15];}
static uint8_t initialized;
void pwn_owned_watchdog_poll(void){
 if(!pwn_owned_app_context()||pwn_owned_failed())return;
#ifdef PWNRING_OWNED_HOST_TEST
 extern uint8_t pwn_owned_host_watchdog_enabled;
 if(pwn_owned_host_watchdog_enabled)WDG_Restart();
#else
 if(((volatile const T_OTP_CFG *)(uintptr_t)OTP_STRUCT_BASE)->wdgEnableInRom)WDG_Restart();
#endif
}
int pwn_owned_set_name(const char *name){
 if(!pwn_owned_setup_context()||!name)return 0;
 uint8_t full[GAP_DEVICE_NAME_LEN]={0},scan[25]={0};unsigned n=0;while(n<24&&name[n]){if(name[n]<32||name[n]>126)return 0;full[n]=(uint8_t)name[n];n++;}
 if(!n||n>23||name[0]==' '||name[n-1]==' ')return 0;
 scan[0]=(uint8_t)(n+1);scan[1]=9;pwn_copy(scan+2,full,n);
 T_GAP_CAUSE cause=le_set_gap_param(GAP_PARAM_DEVICE_NAME,sizeof(full),full);
 DBG_DIRECT("PWNDIAG06 NAME gap cause=%x",(unsigned)cause);
 if(cause!=GAP_CAUSE_SUCCESS)return 0;
 cause=le_adv_set_param(GAP_PARAM_SCAN_RSP_DATA,(uint8_t)(n+2),scan);
 DBG_DIRECT("PWNDIAG06 NAME scan cause=%x",(unsigned)cause);
 return cause==GAP_CAUSE_SUCCESS;
}
int runtime_name_apply(const char *name){return pwn_owned_app_context()&&pwn_owned_set_name(name);}
int runtime_name_restore(void){
  // Universal identity: stock R11C_<mac tail> name derived from our own BD_ADDR, not a per-device literal.
  uint8_t addr[6]={0};T_GAP_CAUSE cause=gap_get_param(GAP_PARAM_BD_ADDR,addr);
  if(!pwn_owned_app_context()||cause!=GAP_CAUSE_SUCCESS)return 0;
  char name[10];pwn_copy(name,"R11C_",5);pwn_owned_hex2(name+5,addr[4]);pwn_owned_hex2(name+7,addr[5]);name[9]=0;
  DBG_DIRECT("PWNDIAG07 NAME restore %s",name);
  return runtime_name_apply(name);
}
uint32_t runtime_ticks(void){return pwn_owned_app_context()?(uint32_t)os_sys_time_get():0;}
unsigned runtime_frequency(void){return 1000;}
int runtime_queue_wakeup_request(void){uint8_t event=EVENT_IO_TO_APP;return pwn_owned_app_context()&&events&&os_msg_send(events,&event,0);}
static void timer_expired(void *ignored){
 (void)ignored;uint32_t mask=runtime_irq_lock();tick_pending=1;runtime_irq_unlock(mask);
 uint8_t event=EVENT_IO_TO_APP;if(!os_msg_send(events,&event,0))wake_failed=1;
}
int runtime_timer_start(void **handle,void (*callback)(void *),uint32_t ms){
 if(!pwn_owned_app_context()||!handle||*handle||!callback||tick_callback||ms!=20)return 0;
 tick_callback=callback;if(!os_timer_create(handle,"pwn_tick",1,ms,true,timer_expired)||!os_timer_start(handle)){tick_callback=0;PWN_OWNED_FAIL(PWN_FAILURE_APP);return 0;}return 1;
}
static void stop_failed_once(uint8_t *reported){
#if PWNRING_FAILURE_SITE_DIAGNOSTIC
 if(pwn_owned_failed())pwn_owned_failure_report();
#endif
 if(pwn_owned_failed()&&!*reported){*reported=1;runtime_mark_queue_fault();(void)le_adv_stop();runtime_disconnect(runtime_connection());}
}
static void owned_task_main(void *ignored){
 (void)ignored;pwn_owned_task_ready(task);
 DBG_DIRECT("PWNDIAG06 TASK enter PRIMASK=%x IPSR=%x CONTROL=%x",__get_PRIMASK(),__get_IPSR(),__get_CONTROL());
 /* Heap peek is confined to the actual guarded APP task, never pre-scheduler setup. */
 if(pwn_owned_app_context()){
  uint32_t data_free=(uint32_t)os_mem_peek(RAM_TYPE_DATA_ON);
  DBG_DIRECT("PWNDIAG06 HEAP data=%x buffer_configured=0",data_free);
 }
#if PWNRING_BENCH_UART_INPUT
 pwn_owned_charger_before_stack_probe();
#endif
 if(!gap_start_bt_stack(events,io,16)){DBG_DIRECT("PWNDIAG06 STACK start fail");PWN_OWNED_FAIL(PWN_FAILURE_APP);for(;;){}}
 DBG_DIRECT("PWNDIAG06 STACK start accepted");
 uint8_t fault_reported=0;
 for(;;){
  uint8_t event=0;if(os_msg_recv(events,&event,20)){
   if(event==EVENT_IO_TO_APP){T_IO_MSG message;if(os_msg_recv(io,&message,0)){/* Direct GAP mode must not post status a second time. */if(message.type==IO_MSG_TYPE_BT_STATUS)PWN_OWNED_FAIL(PWN_FAILURE_APP);}}
   else gap_handle_msg(event);
  }
  if(wake_failed){wake_failed=0;runtime_mark_queue_fault();}
  uint32_t mask=runtime_irq_lock();uint8_t tick=tick_pending;tick_pending=0;runtime_irq_unlock(mask);
  if(tick&&tick_callback)tick_callback(0);
  stop_failed_once(&fault_reported);
  (void)qring_runtime_dispatch_queued();pwn_owned_ready_poll();stop_failed_once(&fault_reported);uint32_t now=runtime_ticks();pwn_owned_update_poll(now);pwn_owned_clock_poll(now);pwn_owned_board_poll(now);pwn_owned_device_poll();pwn_owned_watchdog_poll();
 }
}
int pwn_owned_app_init(void){
 if(initialized)return 0;initialized=1;pwn_owned_begin_setup();
 DBG_DIRECT("PWNDIAG06 SETUP scope=%x phase=%x",(unsigned)pwn_owned_setup_context(),(unsigned)pwn_owned_startup_phase);
 uint8_t adv[]={2,1,6,3,2,0x12,0x18,3,0x19,0xc1,3,17,7,0x9e,0xca,0xdc,0x24,0x0e,0xe5,0xa9,0xe0,0x93,0xf3,0xa3,0xb5,1,0,0x40,0x6e};
 _Static_assert(sizeof(adv)<=31,"Legacy advertising payload limit");
 uint16_t appearance=0x03c1,interval=160;uint8_t type=GAP_ADTYPE_ADV_IND;
 DBG_DIRECT("PWNDIAG06 QUEUES begin");
 int okay=le_gap_init(1);
 DBG_DIRECT("PWNDIAG06 GAP init ok=%x",(unsigned)okay);
 if(okay)DBG_DIRECT("PWNDIAG41 BOND capacity=%x bytes=%x",(unsigned)le_get_max_le_paired_device_num(),(unsigned)le_get_dev_bond_info_len());
 if(okay){DBG_DIRECT("PWNDIAG06 GAP lib begin");gap_lib_init();DBG_DIRECT("PWNDIAG06 GAP lib done");}
 if(okay){okay=os_msg_queue_create(&events,32,sizeof(uint8_t));DBG_DIRECT("PWNDIAG06 EVENT queue ok=%x",(unsigned)okay);}
 if(okay){okay=os_msg_queue_create(&io,16,sizeof(T_IO_MSG));DBG_DIRECT("PWNDIAG06 IO queue ok=%x",(unsigned)okay);}
 DBG_DIRECT("PWNDIAG06 QUEUES done ok=%x",(unsigned)okay);
 if(okay){le_gap_msg_info_way(false);le_register_app_cb(pwn_owned_gap_callback);
  T_GAP_CAUSE cause=le_set_gap_param(GAP_PARAM_APPEARANCE,sizeof(appearance),&appearance);
  DBG_DIRECT("PWNDIAG06 GAP appearance cause=%x",(unsigned)cause);okay=cause==GAP_CAUSE_SUCCESS;
  if(okay){cause=le_adv_set_param(GAP_PARAM_ADV_DATA,sizeof(adv),adv);DBG_DIRECT("PWNDIAG06 ADV data cause=%x",(unsigned)cause);okay=cause==GAP_CAUSE_SUCCESS;}
  if(okay){cause=le_adv_set_param(GAP_PARAM_ADV_EVENT_TYPE,1,&type);DBG_DIRECT("PWNDIAG06 ADV type cause=%x",(unsigned)cause);okay=cause==GAP_CAUSE_SUCCESS;}
  if(okay){cause=le_adv_set_param(GAP_PARAM_ADV_INTERVAL_MIN,2,&interval);DBG_DIRECT("PWNDIAG06 ADV min cause=%x",(unsigned)cause);okay=cause==GAP_CAUSE_SUCCESS;}
  if(okay){cause=le_adv_set_param(GAP_PARAM_ADV_INTERVAL_MAX,2,&interval);DBG_DIRECT("PWNDIAG06 ADV max cause=%x",(unsigned)cause);okay=cause==GAP_CAUSE_SUCCESS;}
  if(okay){uint8_t mac[6]={0};T_GAP_CAUSE nc=gap_get_param(GAP_PARAM_BD_ADDR,mac);char name[10]={0};
   if(nc==GAP_CAUSE_SUCCESS){pwn_copy(name,"R11C_",5);pwn_owned_hex2(name+5,mac[4]);pwn_owned_hex2(name+7,mac[5]);name[9]=0;}
   okay=pwn_owned_set_name(name);DBG_DIRECT("PWNDIAG06 NAME init %s ok=%x",name,(unsigned)okay);}
  if(okay){
   volatile const T_OTP_CFG *config=(volatile const T_OTP_CFG *)(uintptr_t)OTP_STRUCT_BASE;
   DBG_DIRECT("PWNDIAG06 RAM app_addr=%x app_size=%x heap_data=%x heap_buffer=%x",(unsigned)config->appDataAddr,(unsigned)config->appDataSize,(unsigned)config->heapDataONSize,(unsigned)config->heapBufferONSize);
   okay=pwn_owned_services_init();DBG_DIRECT("PWNDIAG06 SERVICES init ok=%x",(unsigned)okay);
  }
 }
 pwn_owned_end_setup();if(!okay){DBG_DIRECT("PWNDIAG06 SETUP failed");PWN_OWNED_FAIL(PWN_FAILURE_APP);return 0;}
 DBG_DIRECT("PWNDIAG06 TASK create begin");
 if(!os_task_create(&task,"pwn_app",owned_task_main,0,3584,1)){DBG_DIRECT("PWNDIAG06 TASK create failed");PWN_OWNED_FAIL(PWN_FAILURE_APP);return 0;}
 DBG_DIRECT("PWNDIAG06 TASK create accepted");return 1;
}
