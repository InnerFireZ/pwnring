/* Isolated exact113 keyboard-only service. No old HID code or data dependencies.
 * Requires suppression of every legacy HID sender before integration. */
#include <stdint.h>
#include <stddef.h>
#include "keyboard_adapter.h"
#include "keyboard_assets.h"
typedef void (*post_cb)(uint8_t,uint8_t,uint16_t,uint16_t,uint8_t *);
typedef uint32_t (*read_cb)(uint8_t,uint8_t,uint16_t,uint16_t,uint16_t *,const uint8_t **);
typedef uint32_t (*write_cb)(uint8_t,uint8_t,uint16_t,uint32_t,uint16_t,uint8_t *,post_cb *);
typedef void (*cccd_cb)(uint8_t,uint8_t,uint16_t,uint16_t);
struct callbacks {read_cb read;write_cb write;cccd_cb cccd;};
typedef uint8_t (*register_fn)(uint8_t *,const uint8_t *,uint16_t,struct callbacks);
typedef uint8_t (*send_fn)(uint8_t,uint8_t,uint16_t,const uint8_t *,uint16_t,uint32_t);
#ifdef ORBIT_KEYBOARD_TEST
extern uint8_t server_register(uint8_t *,const uint8_t *,uint16_t,struct callbacks);
extern uint8_t server_send(uint8_t,uint8_t,uint16_t,const uint8_t *,uint16_t,uint32_t);
extern uint8_t current_connection,current_service,current_connection_state,current_protocol_mode;
#else
#define server_register ((register_fn)(uintptr_t)0x83c995)
#define server_send ((send_fn)(uintptr_t)0x83ca5f)
#define current_connection (*(volatile uint8_t *)0x209e52)
#define current_service (*(volatile uint8_t *)0x209e5f)
#define current_connection_state (*(volatile uint8_t *)0x209e51)
#define current_protocol_mode (*(volatile uint8_t *)0x20cd10)
#endif
static uint32_t keyboard_read(uint8_t conn,uint8_t service,uint16_t index,uint16_t offset,uint16_t *length,const uint8_t **value){
    (void)service;(void)offset;
    if(index==4){*value=keyboard_map;*length=sizeof(keyboard_map);return 0;}
    struct orbit_keyboard_state *s=orbit_keyboard_state();
    if(index!=8||!s)return 0x40a;
    static const uint8_t neutral[8]={0};
    *value=orbit_keyboard_authorized(conn)?s->last_report:neutral;*length=8;return 0;
}
static uint32_t keyboard_write(uint8_t conn,uint8_t service,uint16_t index,uint32_t type,uint16_t length,uint8_t *value,post_cb *post){
    (void)conn;(void)service;(void)post; /* Stock callback also leaves post-proc storage untouched. */
    struct orbit_keyboard_state *s=orbit_keyboard_state();
    if(!s||!value||length!=1||type>1||*value>1)return 0x404;
    if(index!=6)return 0x40a;
    s->suspended=(uint8_t)!*value;s->subscribed=*value&s->notify_enabled;return 0;
}
static void keyboard_cccd(uint8_t conn,uint8_t service,uint16_t index,uint16_t bits){
    (void)service;
    struct orbit_keyboard_state *s=orbit_keyboard_state();
    if(s&&index==9){s->connection=conn;s->notify_enabled=bits==1;s->subscribed=s->notify_enabled&(s->suspended^1);}
}
uint8_t orbit_keyboard_register(void *callback){
    (void)callback;
    struct orbit_keyboard_state *s=orbit_keyboard_state();if(!s)return 255;
    uint8_t *raw=(uint8_t *)s;for(unsigned i=0;i<sizeof(*s);i++)raw[i]=0;
    static const uint8_t offsets[]={0,2,3,4,5,18,24};
    for(unsigned i=0;i<11;i++)for(unsigned j=0;j<7;j++)s->attrs[i*28+offsets[j]]=keyboard_schema[i][j];
    s->attrs[2*28+7]=2;current_protocol_mode=1;
    uint8_t service=255;struct callbacks cb={keyboard_read,keyboard_write,keyboard_cccd};
    uint8_t accepted=server_register(&service,s->attrs,sizeof(s->attrs),cb);
    s->registered=accepted&&service!=255;return s->registered?service:255;
}
int orbit_keyboard_send(const uint8_t report[8]){
    struct orbit_keyboard_state *s=orbit_keyboard_state();
    if(!s||!report||!s->registered||!s->subscribed||current_connection_state!=2||current_service==255||current_protocol_mode!=1||s->connection!=current_connection||!orbit_keyboard_authorized(current_connection))return 0;
    for(unsigned i=0;i<8;i++)s->last_report[i]=report[i];
    return server_send(current_connection,current_service,8,s->last_report,8,1)?1:0;
}
void orbit_keyboard_disconnected(void){
    struct orbit_keyboard_state *s=orbit_keyboard_state();
    if(s){s->subscribed=s->notify_enabled=s->suspended=0;for(unsigned i=0;i<8;i++)s->last_report[i]=0;}
    current_protocol_mode=1;
}
