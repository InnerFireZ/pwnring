extern void __aeabi_memclr(void *,__SIZE_TYPE__);
#include "hid_runtime.h"
#include "../no-display-security/keyboard_attributes.h"
static uint32_t read_value(uint8_t conn,uint8_t service,uint16_t index,uint16_t offset,uint16_t *length,const uint8_t **value){
    (void)service;(void)offset;
    if(index==4){*value=pwn_keyboard_map;*length=sizeof(pwn_keyboard_map);return 0;}
    struct orbit_keyboard_state *s=orbit_keyboard_state();
    if(index!=8||!s)return 0x40a;
    struct orbit_runtime *runtime=orbit_runtime_state();
    static const uint8_t neutral[8]={0};*value=runtime&&runtime->hid.mode&&!runtime_hid_transport_inhibited()&&orbit_keyboard_authorized(conn)?s->last_report:neutral;*length=8;return 0;
}
static uint32_t write_value(uint8_t conn,uint8_t service,uint16_t index,uint32_t type,uint16_t length,uint8_t *value,runtime_post_cb *post){
    (void)service;(void)post;
    if(!value||length!=1||type>1||*value>1)return 0x404;
    if(index!=6)return 0x40a;
    uint32_t epoch=runtime_current_epoch();uint8_t peer[7];
    if(!sec_port_link_context(conn,peer)||epoch!=runtime_current_epoch())return 0x411;
    return qring_keyboard_produce(RUNTIME_CONTROL,conn,index,*value,epoch,peer)?0:0x411;
}
static void cccd(uint8_t conn,uint8_t service,uint16_t index,uint16_t bits){
    (void)service;if(index!=9)return;
    uint32_t epoch=runtime_current_epoch();uint8_t peer[7];
    if(sec_port_link_context(conn,peer)&&epoch==runtime_current_epoch())(void)qring_keyboard_produce(RUNTIME_CCCD,conn,index,bits,epoch,peer);
}
void orbit_keyboard_event(unsigned kind,unsigned conn,unsigned index,unsigned value){
    struct orbit_keyboard_state *s=orbit_keyboard_state();if(!s||conn!=runtime_connection())return;
    if(kind==RUNTIME_CCCD&&index==9){s->connection=(uint8_t)conn;s->notify_enabled=value==1;s->subscribed=s->notify_enabled&(s->suspended^1);}
    else if(kind==RUNTIME_CONTROL&&index==6&&value<=1&&orbit_keyboard_authorized((uint8_t)conn)){
        s->suspended=(uint8_t)!value;s->subscribed=(uint8_t)value&s->notify_enabled;
    }
}
uint8_t orbit_keyboard_register(void *callback){
    (void)callback;struct orbit_keyboard_state *s=orbit_keyboard_state();if(!s)return 255;
    /* Native failure can retain this table; a second call must not clear or append it. */
    if(s->registration_attempted)return s->registered?s->service:255;
    __aeabi_memclr(s,sizeof(*s));
    s->registration_attempted=1;
    static const uint8_t offsets[]={0,2,3,4,5,18,24};
    for(unsigned i=0;i<11;i++)for(unsigned j=0;j<7;j++)s->attrs[i*28+offsets[j]]=pwn_keyboard_schema[i][j];
    s->attrs[2*28+7]=2;s->service=255;
    struct runtime_gatt_callbacks callbacks={read_value,write_value,cccd};
    uint8_t accepted=runtime_server_register(&s->service,s->attrs,sizeof(s->attrs),callbacks);
    s->registered=accepted&&s->service!=255;return s->registered?s->service:255;
}
int orbit_keyboard_send(const uint8_t report[8]){
    struct orbit_keyboard_state *s=orbit_keyboard_state();
    if(!s||!report||!s->registered||!s->subscribed||runtime_link()!=2||s->service==255||
       s->connection!=runtime_connection()||!orbit_keyboard_authorized((uint8_t)runtime_connection()))return 0;
    struct orbit_runtime *runtime=orbit_runtime_state();if(!runtime)return 0;
    if(!runtime->hid.mode)for(unsigned i=0;i<8;i++)if(report[i])return 0;
    if(runtime_hid_transport_inhibited())for(unsigned i=0;i<8;i++)if(report[i])return 0;
    for(unsigned i=0;i<8;i++)s->last_report[i]=report[i];
    return runtime_server_send((uint8_t)runtime_connection(),s->service,8,s->last_report,8,1)?1:0;
}
void orbit_keyboard_disconnected(void){
    struct orbit_keyboard_state *s=orbit_keyboard_state();if(s){s->subscribed=s->notify_enabled=s->suspended=0;for(unsigned i=0;i<8;i++)s->last_report[i]=0;}
}
