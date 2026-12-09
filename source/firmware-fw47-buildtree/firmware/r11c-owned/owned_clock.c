#include "owned_clock.h"
#include "owned_ble.h"
#include "owned_update.h"
#include "../../analysis/r11c-1304-stock/runtime-port/hid_runtime.h"
static uint8_t synchronized;
static uint32_t time_ms,last_ms;
void pwn_owned_clock_poll(uint32_t now_ms){
 if(!synchronized||!pwn_owned_app_context())return;
 /* APP polls every20ms; unsigned subtraction also spans the source tick wrap. */
 uint32_t delta=now_ms-last_ms;last_ms=now_ms;time_ms=(time_ms+delta%86400000u)%86400000u;
}
uint32_t pwn_owned_clock_command(uint8_t conn,const uint8_t p[16]){
 struct pwn_owned_link source;struct orbit_runtime *s=orbit_runtime_state();
 if(!p||!s||!s->operational||!pwn_owned_link_snapshot(conn,&source)||!orbit_runtime_owner(conn)||pwn_owned_update_busy()||orbit_runtime_active()||s->upload.active)return APP_RESULT_APP_ERR;
 uint8_t sum=0;for(unsigned i=0;i<15;i++)sum+=p[i];
 if(p[0]!=0x72||p[1]!=0xf5||p[2]!=1||sum!=p[15])return APP_RESULT_VALUE_NOT_ALLOWED;
 for(unsigned i=7;i<15;i++)if(p[i])return APP_RESULT_VALUE_NOT_ALLOWED;
 uint32_t seconds=(uint32_t)p[3]|(uint32_t)p[4]<<8|(uint32_t)p[5]<<16|(uint32_t)p[6]<<24;
 if(seconds>=86400)return APP_RESULT_VALUE_NOT_ALLOWED;
 time_ms=seconds*1000;last_ms=runtime_ticks();synchronized=1;return APP_RESULT_SUCCESS;
}
int pwn_owned_wall_clock(char text[5]){
 if(!text||!synchronized||!pwn_owned_app_context())return 0;
 pwn_owned_clock_poll(runtime_ticks());uint32_t minutes=time_ms/60000,hour=minutes/60;
 text[0]=(char)('0'+hour/10);text[1]=(char)('0'+hour%10);text[2]=' ';text[3]=(char)('0'+minutes%60/10);text[4]=(char)('0'+minutes%10);return 1;
}
