/* Owned replacement of the immutable portable renderer; preserves its frames. */
#include "../../analysis/r11c-1304-stock/runtime-port/hid_runtime.h"
#include "board.h"
#include "owned_device.h"
#include "owned_ble.h"
#include "owned_update.h"
#include "owned_memory.h"
static uint8_t pending_frame[16],pending_valid;
static uint32_t pending_epoch;
int orbit_device_name(const char *name){
 if(!name||!name[0]||name[0]==' ')return 0;
 unsigned n=0;while(n<24&&name[n]){if(name[n]<32||name[n]>126)return 0;n++;}
 return n&&n<24&&name[n-1]!=' '?runtime_name_apply(name):0;
}
int orbit_device_restore_name(void){return runtime_name_restore();}
void pwn_owned_device_cancel_pending(void){if(pwn_owned_app_context())pending_valid=0;}
void pwn_owned_device_poll(void){
 if(!pending_valid||!pwn_owned_app_context())return;
 if(pwn_owned_update_busy()||pending_epoch!=runtime_current_epoch()){pending_valid=0;return;}
 int result=pwn_owned_display_submit(pending_frame,16);
 if(result!=PWN_DISPLAY_FULL)pending_valid=0;
}
int orbit_device_execution_indicator(unsigned color,int running){
 if(color>2||(running!=0&&running!=1)||!pwn_owned_app_context())return 0;
 pending_valid=0;
 uint8_t frame[16]={3,(uint8_t)color,0,0,0,0,0,0x32};
 if(running){frame[3]=6;frame[4]=0x4f;frame[5]=0x4f;frame[6]=7;}
 frame[8]=(uint8_t)runtime_brightness_on();frame[9]=(uint8_t)runtime_brightness_off();
 int result=pwn_owned_display_submit(frame,16);
 if(result==PWN_DISPLAY_FULL){pwn_copy(pending_frame,frame,16);pending_epoch=runtime_current_epoch();pending_valid=1;}
 /* Accepted means copied to the UART queue or the latest-indicator slot. */
 return result==PWN_DISPLAY_COPIED||result==PWN_DISPLAY_FULL;
}
int orbit_device_indicator(unsigned color){return orbit_device_execution_indicator(color,0);}
