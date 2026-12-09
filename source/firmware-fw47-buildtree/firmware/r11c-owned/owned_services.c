#include "owned_ble.h"
#include "../../analysis/r11c-1304-stock/runtime-port/hid_runtime.h"
#include "gatt.h"
#include "owned_update.h"
#include "owned_clock.h"
#include "owned_memory.h"
#include "board.h"
#include <stddef.h>
#include "trace.h"
#include "private_store.h"
#include "owned_reboot.h"
#include "rtl876x_wdg.h"
_Static_assert(sizeof(T_WRITE_TYPE)==4&&sizeof(T_APP_RESULT)==4,"Default-int scalar-handler ABI");
_Static_assert(sizeof(void *)!=4||sizeof(T_ATTRIB_APPL)==28,"SDK attribute ABI");
static uint8_t control_id=255,dis_id=255,keyboard_id=255,uart_enabled,reboot_pending;
static uint32_t uart_epoch;
static struct pwn_owned_link reboot_source;
static struct runtime_gatt_callbacks keyboard_callbacks;
static uint8_t keyboard_attributes[308] __attribute__((aligned(4)));
static uint8_t keyboard_attempted,hid_transport_inhibited;
int runtime_hid_transport_inhibited(void){return hid_transport_inhibited!=0;}
void pwn_owned_hid_send_complete(unsigned conn,unsigned service,unsigned index,unsigned cause){
 struct orbit_runtime *runtime=orbit_runtime_state();
 struct orbit_keyboard_state *keyboard=runtime?&runtime->keyboard:0;
 if(!pwn_owned_app_context()||conn>=255||keyboard_id==255||service!=keyboard_id||index!=8||!cause||cause>65535||
    !keyboard||!keyboard->registered||keyboard->service!=keyboard_id)return;
 /* No originating epoch/report token exists; even a stale valid tuple inhibits HID until boot. */
 hid_transport_inhibited=1;
}
static uint8_t nus_service[16]={0x9e,0xca,0xdc,0x24,0x0e,0xe5,0xa9,0xe0,0x93,0xf3,0xa3,0xb5,1,0,0x40,0x6e};
#define NUS_RX 0x9e,0xca,0xdc,0x24,0x0e,0xe5,0xa9,0xe0,0x93,0xf3,0xa3,0xb5,2,0,0x40,0x6e
#define NUS_TX 0x9e,0xca,0xdc,0x24,0x0e,0xe5,0xa9,0xe0,0x93,0xf3,0xa3,0xb5,3,0,0x40,0x6e
#define VOLTAGE_MV 0x10,0x54,0x1b,0x12,0xd3,0xed,0x4e,0xae,0x97,0x44,0xce,0x5a,0xf5,0x7a,0xb9,0x95
static const T_ATTRIB_APPL control_attributes[]={
 {ATTRIB_FLAG_LE,{0,0x28},16,nus_service,GATT_PERM_READ},
 {ATTRIB_FLAG_VALUE_INCL,{3,0x28,GATT_CHAR_PROP_WRITE|GATT_CHAR_PROP_WRITE_NO_RSP},1,0,GATT_PERM_READ},
 {ATTRIB_FLAG_UUID_128BIT|ATTRIB_FLAG_VALUE_APPL,{NUS_RX},0,0,GATT_PERM_WRITE},
 {ATTRIB_FLAG_VALUE_INCL,{3,0x28,GATT_CHAR_PROP_NOTIFY},1,0,GATT_PERM_READ},
 {ATTRIB_FLAG_UUID_128BIT|ATTRIB_FLAG_VALUE_APPL,{NUS_TX},0,0,GATT_PERM_NONE},
 {ATTRIB_FLAG_VALUE_INCL|ATTRIB_FLAG_CCCD_APPL,{2,0x29,0,0},2,0,GATT_PERM_READ|GATT_PERM_WRITE},
 {ATTRIB_FLAG_VALUE_INCL,{3,0x28,GATT_CHAR_PROP_READ},1,0,GATT_PERM_READ},
 {ATTRIB_FLAG_UUID_128BIT|ATTRIB_FLAG_VALUE_APPL,{VOLTAGE_MV},2,0,GATT_PERM_READ_ENCRYPTED_REQ}
};
static const char hardware[]="RT11C_V1.0",version[]="RT11C_1.04.47_261206";
/* SDK dis.c development reference identity, not an original ring/OEM ID. */
static const uint8_t development_pnp_id[7]={1,0x5d,0,0,0,0,1};
static const T_ATTRIB_APPL dis_attributes[]={
 {ATTRIB_FLAG_VALUE_INCL|ATTRIB_FLAG_LE,{0,0x28,0x0a,0x18},2,0,GATT_PERM_READ},
 {ATTRIB_FLAG_VALUE_INCL,{3,0x28,GATT_CHAR_PROP_READ},1,0,GATT_PERM_READ},
 {0,{0x27,0x2a},sizeof(hardware)-1,(void *)hardware,GATT_PERM_READ},
 {ATTRIB_FLAG_VALUE_INCL,{3,0x28,GATT_CHAR_PROP_READ},1,0,GATT_PERM_READ},
 {0,{0x26,0x2a},sizeof(version)-1,(void *)version,GATT_PERM_READ},
 {ATTRIB_FLAG_VALUE_INCL,{3,0x28,GATT_CHAR_PROP_READ},1,0,GATT_PERM_READ},
 {0,{0x50,0x2a},sizeof(development_pnp_id),(void *)development_pnp_id,GATT_PERM_READ}
};
static T_APP_RESULT voltage_read(uint8_t conn,T_SERVER_ID service,uint16_t index,uint16_t offset,uint16_t *length,uint8_t **value){
 static uint8_t bytes[2];struct pwn_owned_link source;uint16_t millivolts;
 if(!length||!value||control_id==255||service!=control_id||index!=7||!pwn_owned_app_context()||!pwn_owned_link_snapshot(conn,&source))return APP_RESULT_APP_ERR;
 if(offset>2)return APP_RESULT_INVALID_OFFSET;
 if(!pwn_owned_battery_voltage_mv(&millivolts))return APP_RESULT_APP_ERR;
 bytes[0]=(uint8_t)millivolts;bytes[1]=(uint8_t)(millivolts>>8);
 *length=(uint16_t)(2-offset);*value=bytes+offset;return APP_RESULT_SUCCESS;
}
static void reboot_post(uint8_t conn,T_SERVER_ID service,uint16_t index,uint16_t length,uint8_t *value){
 struct pwn_owned_link current;int pending=reboot_pending;reboot_pending=0;
 if(!pending||service!=control_id||index!=2||!pwn_owned_reboot_frame(value,length)||pwn_owned_update_busy()||
    !pwn_owned_link_snapshot(conn,&current)||current.epoch!=reboot_source.epoch||current.conn!=reboot_source.conn||
    pwn_compare(current.peer,reboot_source.peer,7)||!orbit_runtime_owner(conn))return;
 WDG_SystemReset(RESET_ALL,UART_CMD_RESET);
}
static T_APP_RESULT control_write(uint8_t conn,T_SERVER_ID service,uint16_t index,T_WRITE_TYPE type,uint16_t length,uint8_t *value,P_FUN_WRITE_IND_POST_PROC *post){
 struct pwn_owned_link source;
 if(service!=control_id||!pwn_owned_link_snapshot(conn,&source))return APP_RESULT_APP_ERR;
 if(index!=2||!value||length!=16||(uint32_t)type>1)return APP_RESULT_INVALID_VALUE_SIZE;
 if(pwn_owned_update_busy()&&!(value[0]==0x72&&value[1]==0xf3&&value[2]==0))return APP_RESULT_APP_ERR;
 if(value[0]==3)return (T_APP_RESULT)runtime_stock_uart(conn,service,index,(uint32_t)type,length,value,(runtime_post_cb *)post);
 if(value[0]!=0x72)return APP_RESULT_ATTR_NOT_FOUND;
 const uint8_t command=value[1],argument=value[2];
 /* Provisioning uses the existing status and physical-owner-claim flow only. */
 if(command==0xf3)
  return (T_APP_RESULT)pwn_uart_write(conn,service,index,(uint32_t)type,length,value,(runtime_post_cb *)post,source.epoch,source.peer);
 if(!orbit_runtime_owner(conn))return APP_RESULT_APP_ERR;
 if(command==0xf6){
  if(type!=WRITE_REQUEST||!post||!pwn_owned_reboot_frame(value,length))return APP_RESULT_VALUE_NOT_ALLOWED;
  reboot_source=source;reboot_pending=1;*post=reboot_post;return APP_RESULT_SUCCESS;
 }
 if(command==0x84){
  unsigned sum=0;for(unsigned i=0;i<15;i++)sum+=value[i];
  if((uint8_t)sum!=value[15]||argument>7||value[3]>1)return APP_RESULT_VALUE_NOT_ALLOWED;
  for(unsigned i=4;i<15;i++)if(value[i])return APP_RESULT_VALUE_NOT_ALLOWED;
  return pwn_owned_led_request(conn,argument,value[3])?APP_RESULT_SUCCESS:APP_RESULT_APP_ERR;
 }
 if(command==0xf5)return (T_APP_RESULT)pwn_owned_clock_command(conn,value);
 if((command==0xf0&&(argument==1||argument==4))||command==1||(command>=0x80&&command<=0x82))
  return (T_APP_RESULT)pwn_uart_write(conn,service,index,(uint32_t)type,length,value,(runtime_post_cb *)post,source.epoch,source.peer);
 return APP_RESULT_ATTR_NOT_FOUND;
}
void pwn_owned_control_subscription(unsigned conn,unsigned service,unsigned index,unsigned bits){
 struct pwn_owned_link source;if(service!=control_id||index!=5||!pwn_owned_link_snapshot(conn,&source))return;
 uart_epoch=source.epoch;uart_enabled=bits==1;
}
static void control_cccd(uint8_t conn,T_SERVER_ID service,uint16_t index,uint16_t bits){pwn_owned_control_subscription(conn,service,index,bits);}
void pwn_owned_services_disconnected(void){uart_enabled=reboot_pending=0;uart_epoch=0;pwn_owned_update_disconnected();}
#if PWNRING_BENCH_UART_INPUT
static uint32_t battery_notify_attempts,battery_notify_dropped,battery_notify_accepted,battery_notify_rejected;
static uint32_t battery_notify_last,battery_notify_at;
void pwn_owned_battery_transport_diagnostics(uint32_t now_ms){
 (void)now_ms;if(!pwn_owned_app_context()||pwn_owned_update_busy())return;
 DBG_DIRECT("PWNBAT04 NUS enabled=%x epoch=%x",(unsigned)uart_enabled,(unsigned)uart_epoch);
 DBG_DIRECT("PWNBAT04 NUS conn=%x current_epoch=%x",(unsigned)runtime_connection(),(unsigned)runtime_current_epoch());
 DBG_DIRECT("PWNBAT04 NOTIFY attempts=%x dropped=%x",(unsigned)battery_notify_attempts,(unsigned)battery_notify_dropped);
 DBG_DIRECT("PWNBAT04 NOTIFY accepted=%x rejected=%x",(unsigned)battery_notify_accepted,(unsigned)battery_notify_rejected);
 DBG_DIRECT("PWNBAT04 NOTIFY last=%x at=%x",(unsigned)battery_notify_last,(unsigned)battery_notify_at);
}
#endif
static const uint8_t *internal_led_capabilities(const uint8_t *packet,uint8_t output[16]){
 if(!packet||packet[0]!=0x72||packet[1]!=0xf2||packet[2]!=1||packet[3]||packet[4]!=1)return packet;
 pwn_copy(output,packet,16);
 output[5]|=0x20;
 unsigned sum=0;for(unsigned i=0;i<15;i++)sum+=output[i];
 output[15]=(uint8_t)sum;
 return output;
}
void runtime_notify(const uint8_t packet[16]){
 uint8_t capabilities[16];
 packet=internal_led_capabilities(packet,capabilities);
#if PWNRING_BENCH_UART_INPUT
 int battery=packet&&packet[0]==3;
 if(battery){battery_notify_attempts++;battery_notify_at=runtime_ticks();}
 struct pwn_owned_link source;if(!packet||!uart_enabled||!pwn_owned_link_snapshot(runtime_connection(),&source)||source.epoch!=uart_epoch||runtime_link()!=2){
  if(battery){battery_notify_dropped++;battery_notify_last=1;}return;
 }
 bool accepted=server_send_data(source.conn,control_id,4,(uint8_t *)packet,16,GATT_PDU_TYPE_NOTIFICATION);
 if(battery){if(accepted)battery_notify_accepted++;else battery_notify_rejected++;battery_notify_last=accepted?3u:2u;}
#else
 struct pwn_owned_link source;if(!packet||!uart_enabled||!pwn_owned_link_snapshot(runtime_connection(),&source)||source.epoch!=uart_epoch||runtime_link()!=2)return;
 /* SDK's example passes a stack byte: input is borrowed only during this call. */
 (void)server_send_data(source.conn,control_id,4,(uint8_t *)packet,16,GATT_PDU_TYPE_NOTIFICATION);
#endif
}
static T_APP_RESULT keyboard_read(uint8_t conn,T_SERVER_ID service,uint16_t index,uint16_t offset,uint16_t *length,uint8_t **value){
 /* Input reports must not escape through encrypted GATT reads either. */
 if(index==8)return APP_RESULT_APP_ERR;
 struct pwn_owned_link source;if(service!=keyboard_id||!keyboard_callbacks.read||!pwn_owned_link_snapshot(conn,&source))return APP_RESULT_APP_ERR;
 const uint8_t *out=0;uint32_t result=keyboard_callbacks.read(conn,service,index,offset,length,&out);if(!result)*value=(uint8_t *)out;return (T_APP_RESULT)result;
}
static T_APP_RESULT keyboard_write(uint8_t conn,T_SERVER_ID service,uint16_t index,T_WRITE_TYPE type,uint16_t length,uint8_t *value,P_FUN_WRITE_IND_POST_PROC *post){
 struct pwn_owned_link source;if(pwn_owned_update_busy()||service!=keyboard_id||!keyboard_callbacks.write||!pwn_owned_link_snapshot(conn,&source))return APP_RESULT_APP_ERR;
 return (T_APP_RESULT)keyboard_callbacks.write(conn,service,index,(uint32_t)type,length,value,(runtime_post_cb *)post);
}
static void keyboard_cccd(uint8_t conn,T_SERVER_ID service,uint16_t index,uint16_t bits){struct pwn_owned_link source;if((!pwn_owned_update_busy()||bits==0)&&service==keyboard_id&&keyboard_callbacks.cccd&&pwn_owned_link_snapshot(conn,&source))keyboard_callbacks.cccd(conn,service,index,bits);}
uint8_t runtime_server_register(uint8_t *service,const uint8_t *attrs,uint16_t length,struct runtime_gatt_callbacks callbacks){
 int context=pwn_owned_setup_context();
 DBG_DIRECT("PWNDIAG06 KB provider context=%x attempted=%x length=%x",(unsigned)context,(unsigned)keyboard_attempted,(unsigned)length);
 unsigned reject=(!context?1u:0u)|(keyboard_attempted?2u:0u)|(!service?4u:0u)|(!attrs?8u:0u)|(length!=308?16u:0u)|(!callbacks.read?32u:0u)|(!callbacks.write?64u:0u)|(!callbacks.cccd?128u:0u);
 if(reject){DBG_DIRECT("PWNDIAG06 KB provider reject=%x",reject);return 0;}
 keyboard_attempted=1;keyboard_callbacks=callbacks;pwn_copy(keyboard_attributes,attrs,length);keyboard_attributes[1]|=(uint8_t)(ATTRIB_FLAG_LE>>8);
 /* Harden only the owned clone; canonical schema/caller bytes stay unchanged. */
 static const uint8_t encrypted_reads[]={2,4,10};
 for(unsigned i=0;i<sizeof(encrypted_reads);i++)for(unsigned byte=0;byte<4;byte++)
  keyboard_attributes[28*encrypted_reads[i]+24+byte]=(uint8_t)((uint32_t)GATT_PERM_READ_ENCRYPTED_REQ>>(8*byte));
 keyboard_attributes[28*10]&=(uint8_t)~ATTRIB_FLAG_CCCD_APPL;
 static const T_FUN_GATT_SERVICE_CBS table={keyboard_read,keyboard_write,keyboard_cccd};
 DBG_DIRECT("PWNDIAG06 KB add begin");
 bool accepted=server_add_service(&keyboard_id,keyboard_attributes,length,table);*service=keyboard_id;
 DBG_DIRECT("PWNDIAG06 KB add ok=%x id=%x",(unsigned)accepted,(unsigned)keyboard_id);
 return accepted&&keyboard_id!=255;
}
uint8_t runtime_server_send(uint8_t conn,uint8_t service,uint16_t index,const uint8_t *data,uint16_t length,uint32_t type){
 struct pwn_owned_link source;if(pwn_owned_update_busy()||!data||service!=keyboard_id||index!=8||length!=8||type!=1||!pwn_owned_link_snapshot(conn,&source)||runtime_connection()!=conn||runtime_link()!=2)return 0;
 if(runtime_hid_transport_inhibited())for(unsigned i=0;i<8;i++)if(data[i])return 0;
 return server_send_data(conn,service,index,(uint8_t *)data,length,GATT_PDU_TYPE_NOTIFICATION)?1:0;
}
int pwn_owned_services_init(void){
 static const T_FUN_GATT_SERVICE_CBS control={voltage_read,control_write,control_cccd},dis={0,0,0};
 DBG_DIRECT("PWNDIAG06 SERVER init begin slots=5");server_init(5);DBG_DIRECT("PWNDIAG06 SERVER init done");
 DBG_DIRECT("PWNDIAG06 SERVER callback register begin");pwn_owned_register_server_callback();DBG_DIRECT("PWNDIAG06 SERVER callback register done");
 DBG_DIRECT("PWNDIAG06 CONTROL add begin");
 bool added=server_add_service(&control_id,(uint8_t *)control_attributes,sizeof(control_attributes),control);
 DBG_DIRECT("PWNDIAG06 CONTROL add ok=%x id=%x",(unsigned)added,(unsigned)control_id);
 if(!added||control_id==255)return 0;
 DBG_DIRECT("PWNDIAG06 DIS add begin");added=server_add_service(&dis_id,(uint8_t *)dis_attributes,sizeof(dis_attributes),dis);
 DBG_DIRECT("PWNDIAG06 DIS add ok=%x id=%x",(unsigned)added,(unsigned)dis_id);
 if(!added||dis_id==255)return 0;
 struct pwn_private_store *store=runtime_private_store_port();
 DBG_DIRECT("PWNDIAG06 PRIVATE port=%x state_size=%x",(unsigned)(uintptr_t)store,(unsigned)sizeof(struct orbit_runtime));
 if(store)DBG_DIRECT("PWNDIAG06 PRIVATE ready=%x allocated=%x cookie=%x state=%x",(unsigned)store->ready,(unsigned)store->allocated,(unsigned)store->anchor.cookie,(unsigned)(uintptr_t)store->anchor.state);
 DBG_DIRECT("PWNDIAG06 HID register begin");uint8_t hid=qring_hid_register(0);
 DBG_DIRECT("PWNDIAG06 HID register id=%x",(unsigned)hid);
 if(hid==255)return 0;
 struct orbit_runtime *runtime=orbit_runtime_state();
 DBG_DIRECT("PWNDIAG06 RUNTIME state=%x",(unsigned)(uintptr_t)runtime);
 if(!runtime)return 0;
 DBG_DIRECT("PWNDIAG06 RUNTIME boot_ok=%x registered=%x attempted=%x service=%x",(unsigned)runtime->security.boot_ok,(unsigned)runtime->keyboard.registered,(unsigned)runtime->keyboard.registration_attempted,(unsigned)runtime->keyboard.service);
 if(!runtime->security.boot_ok)return 0;
 DBG_DIRECT("PWNDIAG06 UPDATE init begin");int updated=pwn_owned_update_service_init();DBG_DIRECT("PWNDIAG06 UPDATE init ok=%x",(unsigned)updated);
 return updated;
}
