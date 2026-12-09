#define ORBIT_DEVICE_TEST
#define ORBIT_CLOCK_TEST
#include "hid_device.c"
#include <assert.h>
#include <string.h>
#include <stdio.h>
static struct orbit_runtime state;
static unsigned owner,active,legacy_calls,hid_calls,display_calls,fail_param,fail_update;
static uint8_t screen[16],name_arg[40],adv_arg[31];
uint8_t device_adv[31],device_name[24],device_bright_on=3,device_bright_off=21;
struct orbit_runtime *orbit_runtime_state(void){return &state;}
int orbit_runtime_owner(unsigned c){return c==7&&owner;}
int orbit_runtime_active(void){return active;}
void qring_text_handler(const uint8_t *p){(void)p;hid_calls++;}
unsigned device_gap_param(unsigned p,unsigned n,const void *v){assert(p==0x222&&n==40);memcpy(name_arg,v,n);return fail_param;}
unsigned device_adv_param(unsigned p,unsigned n,const void *v){assert(p==0x261&&n==31);memcpy(adv_arg,v,n);return fail_param;}
unsigned device_adv_update(void){return fail_update;}
void device_display(const uint8_t *p,unsigned n){assert(n==16);memcpy(screen,p,n);display_calls++;}
#define WRITE_STUB(name) unsigned name(uint8_t c,uint8_t s,uint16_t i,uint32_t t,uint16_t n,uint8_t *p,void *post){(void)c;(void)s;(void)i;(void)t;(void)n;(void)p;(void)post;legacy_calls++;return 0;}
WRITE_STUB(device_uart)
WRITE_STUB(device_ota)
WRITE_STUB(device_aux)
static void seal(uint8_t *p){unsigned sum=0;for(unsigned i=0;i<15;i++)sum+=p[i];p[15]=(uint8_t)sum;}
int main(void){
 assert(orbit_device_name("ORBIT_KEYS"));assert(!strcmp((char *)name_arg,"ORBIT_KEYS"));
 assert(adv_arg[3]==11&&adv_arg[4]==9&&!memcmp(adv_arg+5,"ORBIT_KEYS",10));
 assert(!orbit_device_name(0)&&!orbit_device_name("")&&!orbit_device_name(" bad")&&!orbit_device_name("bad "));
 assert(!orbit_device_name("abcdefghijklmnopqrstuvwx"));
 fail_param=1;assert(!orbit_device_name("A"));fail_param=0;fail_update=1;assert(!orbit_device_name("A"));fail_update=0;
 assert(orbit_device_restore_name()&&!strcmp((char *)device_name,"ORBIT_1337"));
 assert(!orbit_security_show_passkey(123456));state.security.window=1;
 assert(orbit_security_show_passkey(123));assert(!memcmp(screen+2,(uint8_t[]){0x3f,0x3f,0x3f,0x40,0x40},5));
 assert(orbit_device_pairing_tick(1500));assert(!memcmp(screen+2,(uint8_t[]){0x40,0x40,6,0x5b,0x4f},5));
 assert(!orbit_security_show_passkey(1000000));
 state.security.auth_valid=1;assert(!orbit_device_pairing_tick(3000)&&!state.passkey_active);
 assert(!memcmp(screen+2,(uint8_t[]){0,0,0,0,0},5));
 for(unsigned c=0;c<=2;c++){assert(orbit_device_indicator(c));assert(screen[1]==c&&!memcmp(screen+2,(uint8_t[]){0,0,0,0,0},5));}
 assert(!orbit_device_indicator(3));
 for(unsigned c=0;c<=2;c++){
  assert(orbit_device_execution_indicator(c,1));
  assert(screen[1]==c&&!memcmp(screen+2,(uint8_t[]){0,6,0x4f,0x4f,7},5));
  assert(screen[8]==device_bright_on&&screen[9]==device_bright_off);
  assert(orbit_device_execution_indicator(c,0));assert(!memcmp(screen+2,(uint8_t[]){0,0,0,0,0},5));
 }
 assert(!orbit_device_execution_indicator(3,1)&&!orbit_device_execution_indicator(1,2));
 uint8_t p[16]={0x72,0xf3,0,1};seal(p);
 assert(!orbit_uart_write(7,1,2,0,16,p,0)&&hid_calls==1);
 p[2]=8;seal(p);assert(!orbit_uart_write(7,1,2,0,16,p,0)&&hid_calls==2);
 p[2]=1;seal(p);assert(orbit_uart_write(7,1,2,0,16,p,0)==0x408);
 owner=1;assert(!orbit_uart_write(7,1,2,0,16,p,0)&&hid_calls==3);
 assert(orbit_uart_write(6,1,2,0,16,p,0)==0x408);
 p[0]=0xc0;seal(p);assert(!orbit_uart_write(7,1,2,0,16,p,0)&&legacy_calls==1);
 active=1;assert(orbit_uart_write(7,1,2,0,16,p,0)==0x408);
 assert(orbit_ota_write(7,1,2,0,16,p,0)==0x408&&orbit_aux_write(7,1,7,0,16,p,0)==0x408);
 active=0;owner=0;assert(orbit_ota_write(7,1,2,0,16,p,0)==0x408&&orbit_aux_write(7,1,7,0,16,p,0)==0x408);
 owner=1;assert(!orbit_ota_write(7,1,2,0,16,p,0)&&!orbit_aux_write(7,1,7,0,16,p,0));
 assert(legacy_calls==3);p[15]^=1;assert(orbit_uart_write(7,1,2,0,16,p,0)==0x40d);
 assert(orbit_uart_write(7,1,2,0,15,p,0)==0x40d&&orbit_uart_write(7,1,2,3,16,p,0)==0x40d);
 puts("Device ports PASS: names, six-digit passkey pages, blank-digit LEDs, owner/mode guards and malformed frames");
}
