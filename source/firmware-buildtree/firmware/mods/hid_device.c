/* Device ports pinned to RT11CR1.01.13 and its active Bluetooth stack. */
#include "hid_runtime.h"
#include "security_ports.h"
typedef unsigned (*write_fn)(uint8_t,uint8_t,uint16_t,uint32_t,uint16_t,uint8_t *,void *);
#ifdef ORBIT_DEVICE_TEST
extern unsigned device_adv_param(unsigned,unsigned,const void *);
extern unsigned device_gap_param(unsigned,unsigned,const void *);
extern unsigned device_adv_update(void);
extern void device_display(const uint8_t *,unsigned);
extern unsigned device_uart(uint8_t,uint8_t,uint16_t,uint32_t,uint16_t,uint8_t *,void *);
extern unsigned device_ota(uint8_t,uint8_t,uint16_t,uint32_t,uint16_t,uint8_t *,void *);
extern unsigned device_aux(uint8_t,uint8_t,uint16_t,uint32_t,uint16_t,uint8_t *,void *);
extern uint8_t device_adv[31],device_name[24],device_bright_on,device_bright_off;
#else
#define device_adv_param ((unsigned (*)(unsigned,unsigned,const void *))(uintptr_t)0x83cca1)
#define device_gap_param ((unsigned (*)(unsigned,unsigned,const void *))(uintptr_t)0x83c8af)
#define device_adv_update ((unsigned (*)(void))(uintptr_t)0x83ccf7)
#define device_display ((void (*)(const uint8_t *,unsigned))(uintptr_t)0x83b05f)
#define device_uart ((write_fn)(uintptr_t)0x82dbcf)
#define device_ota ((write_fn)(uintptr_t)0x82dab7)
#define device_aux ((write_fn)(uintptr_t)0x82dda1)
#define device_adv ((uint8_t *)0x208520)
#define device_name ((uint8_t *)0x208c87)
#define device_bright_on (*(volatile uint8_t *)0x20cd3b)
#define device_bright_off (*(volatile uint8_t *)0x20cd3c)
#endif
int orbit_device_name(const char *name) {
    uint8_t padded[40]={0},adv[31]={2,1,6};unsigned n=0;
    if(!name)return 0;
    while(n<24&&name[n]){if(name[n]<32||name[n]>126)return 0;padded[n]=(uint8_t)name[n];++n;}
    if(!n||n>23||name[0]==' '||name[n-1]==' ')return 0;
    adv[3]=(uint8_t)(n+1);adv[4]=9;
    for(unsigned i=0;i<n;i++)adv[5+i]=padded[i];
    if(device_gap_param(0x222,sizeof(padded),padded)||device_adv_param(0x261,sizeof(adv),adv))return 0;
    for(unsigned i=0;i<24;i++)device_name[i]=padded[i];
    for(unsigned i=0;i<31;i++)device_adv[i]=adv[i];
    /* Stack acceptance only; live advertising/name verification is still required. */
    return device_adv_update()==0;
}
int orbit_device_restore_name(void){return orbit_device_name("ORBIT_1337");}
static void show(const uint8_t digits[5],unsigned color) {
    uint8_t p[16]={3,0,0,0,0,0,0,0x32};p[1]=(uint8_t)color;
    for(unsigned i=0;i<5;i++)p[2+i]=digits[i];
    p[8]=device_bright_on;p[9]=device_bright_off;device_display(p,16);
}
int orbit_device_execution_indicator(unsigned color,int running){
    if(color>2||(running!=0&&running!=1))return 0;
    const uint8_t blank[5]={0},payload[5]={0,6,0x4f,0x4f,7};
    show(running?payload:blank,color);return 1;
}
int orbit_device_indicator(unsigned color){return orbit_device_execution_indicator(color,0);}
static void passkey_page(struct orbit_runtime *s,unsigned page) {
    static const uint8_t digit[10]={0x3f,6,0x5b,0x4f,0x66,0x6d,0x7d,7,0x7f,0x6f};
    uint8_t p[5]={0x40,0x40,0x40,0x40,0x40};
    unsigned first=orbit_divide(s->passkey,1000),value=page==1?first:s->passkey-first*1000;
    unsigned hundreds=orbit_divide(value,100),tens=orbit_divide(value-hundreds*100,10),at=page==1?0:2;
    p[at]=digit[hundreds];p[at+1]=digit[tens];p[at+2]=digit[value-hundreds*100-tens*10];
    show(p,0);s->passkey_active=(uint8_t)page;
}
int orbit_security_show_passkey(uint32_t key) {
    struct orbit_runtime *s=orbit_runtime_state();if(!s||!s->security.window||key>999999)return 0;
    s->passkey=key;s->passkey_started=s->clock.millis;passkey_page(s,1);return 1;
}
int orbit_device_pairing_tick(uint32_t now) {
    struct orbit_runtime *s=orbit_runtime_state();if(!s||!s->passkey_active)return 0;
    if(!s->security.window||s->security.auth_valid){s->passkey_active=0;s->last_led=255;orbit_device_indicator(0);return 0;}
    unsigned page=1+(orbit_divide(now-s->passkey_started,1500)&1);
    if(page!=s->passkey_active)passkey_page(s,page);
    return 1;
}
/* These replace the registered write callbacks, before stock parsing/OTA buffers. */
unsigned orbit_uart_write(uint8_t c,uint8_t service,uint16_t index,uint32_t type,uint16_t n,uint8_t *p,void *post) {
    if(index!=2||!p||n!=16||type>1)return 0x40d;
    unsigned sum=0;for(unsigned i=0;i<15;i++)sum+=p[i];if((sum&255)!=p[15])return 0x40d;
    if(p[0]==0x72&&p[1]==0xf3){
        if(p[2]!=0&&p[2]!=8&&!orbit_runtime_owner(c))return 0x408;
        qring_text_handler(p);return 0;
    }
    if(!orbit_runtime_owner(c)||orbit_runtime_active())return 0x408;
    return device_uart(c,service,index,type,n,p,post);
}
unsigned orbit_ota_write(uint8_t c,uint8_t service,uint16_t index,uint32_t type,uint16_t n,uint8_t *p,void *post) {
    if(!orbit_runtime_owner(c)||orbit_runtime_active())return 0x408;
    return device_ota(c,service,index,type,n,p,post);
}
unsigned orbit_aux_write(uint8_t c,uint8_t service,uint16_t index,uint32_t type,uint16_t n,uint8_t *p,void *post) {
    if(!orbit_runtime_owner(c)||orbit_runtime_active())return 0x408;
    return device_aux(c,service,index,type,n,p,post);
}
