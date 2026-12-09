#include "hid_runtime.h"
int orbit_device_name(const char *name){
    if(!name||!name[0]||name[0]==' ')return 0;
    unsigned n=0;while(n<24&&name[n]){if(name[n]<32||name[n]>126)return 0;n++;}
    return n&&n<24&&name[n-1]!=' '?runtime_name_apply(name):0;
}
int orbit_device_restore_name(void){return runtime_name_restore();}
int orbit_device_execution_indicator(unsigned color,int running){
    if(color>2||(running!=0&&running!=1))return 0;
    uint8_t frame[16]={3,(uint8_t)color,0,0,0,0,0,0x32};
    if(running){frame[3]=6;frame[4]=0x4f;frame[5]=0x4f;frame[6]=7;}
    frame[8]=(uint8_t)runtime_brightness_on();frame[9]=(uint8_t)runtime_brightness_off();
    runtime_display(frame,16);return 1;
}
int orbit_device_indicator(unsigned color){return orbit_device_execution_indicator(color,0);}
