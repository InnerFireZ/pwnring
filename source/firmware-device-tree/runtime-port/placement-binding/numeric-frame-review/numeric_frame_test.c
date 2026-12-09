#include "placement.h"
#include "hid_runtime.h"
#include <assert.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>

static unsigned numeric_checks,display_calls,captured_size,on,off;
static uint8_t captured[16];
#define C(x) do{assert(x);numeric_checks++;}while(0)
unsigned runtime_brightness_on(void){return on;}
unsigned runtime_brightness_off(void){return off;}
void runtime_display(const uint8_t *frame,unsigned size){
    C(size==16);captured_size=size;display_calls++;
    for(unsigned i=0;i<16;i++)captured[i]=frame[i];
}
static void command(uint8_t p[16],unsigned verb){
    memset(p,0,16);p[5]=(uint8_t)verb;p[6]=1;
    if(verb==PLACEMENT_SHOW){p[10]=0x88;p[11]=0x13;}
}
static void one(const uint8_t input[16],unsigned color,unsigned bright_on,unsigned bright_off,int dirty){
    struct pwn_placement state={0};
    struct {uint32_t before;struct pwn_placement_work work;uint32_t after;} guarded;
    uint8_t normal[16],latest[16],p[16];
    memcpy(normal,input,16);normal[1]=(uint8_t)color;
    normal[8]=(uint8_t)bright_on;normal[9]=(uint8_t)bright_off;
    if(dirty){normal[0]=0xa5;normal[7]=0x99;for(unsigned i=10;i<16;i++)normal[i]=(uint8_t)(i+0x80);}
    guarded.before=0x1234abcd;guarded.after=0x9876fedc;
    memset(&guarded.work,0xa5,sizeof(guarded.work));
    C(sizeof(state)==36&&sizeof(guarded.work)==28&&offsetof(struct pwn_placement_work,frame)==8);
    C(pwn_placement_normal(&state,8,normal)==0);command(p,PLACEMENT_SHOW);
    C(pwn_placement_command(&state,8,100,p,0)==0);
    C(pwn_placement_prepare(&state,8,100,0,&guarded.work)==PLACEMENT_SHOW);
    C(!memcmp(state.normal,normal,16));
    on=bright_on;off=bright_off;display_calls=0;captured_size=0;
    C(orbit_device_execution_indicator(color,1)==1);
    C(display_calls==1&&captured_size==16&&!memcmp(captured,guarded.work.frame,16));
    C(guarded.work.frame[0]==3&&guarded.work.frame[7]==0x32);
    C(guarded.work.frame[1]==normal[1]&&guarded.work.frame[8]==normal[8]&&guarded.work.frame[9]==normal[9]);
    for(unsigned i=10;i<16;i++)C(guarded.work.frame[i]==0);
    C(pwn_placement_submitted(&state,&guarded.work,0)==5&&state.phase==PLACEMENT_SHOW_PENDING);
    C(pwn_placement_submitted(&state,&guarded.work,1)==0&&state.phase==PLACEMENT_SHOW_SUBMITTED);
    for(unsigned i=0;i<16;i++)latest[i]=(uint8_t)(normal[i]^0x5a);
    C(pwn_placement_normal(&state,8,latest)==0);command(p,PLACEMENT_RESTORE);
    C(pwn_placement_command(&state,8,101,p,0)==0);
    C(pwn_placement_prepare(&state,8,101,0,&guarded.work)==PLACEMENT_RESTORE);
    C(!memcmp(guarded.work.frame,latest,16));
    C(pwn_placement_submitted(&state,&guarded.work,0)==5&&state.phase==PLACEMENT_RESTORE_PENDING);
    C(pwn_placement_submitted(&state,&guarded.work,1)==0&&state.phase==PLACEMENT_RESTORE_SUBMITTED);
    C(guarded.before==0x1234abcd&&guarded.after==0x9876fedc);
}
int main(void){
    /* Exact raw frames from the existing native formatter receipt. Selector10
       is identified by its source selector, not an inferred screen meaning. */
    const uint8_t frames[3][16]={
        {0x03,0x00,0x3f,0x7f,0x40,0x3f,0x3f,0x32,0x03,0x15,0x08,0x28,0,0,0,0},
        {0x03,0x01,0x00,0x00,0x06,0x5b,0x4f,0x32,0x03,0x15,0,0,0,0,0,0},
        {0x03,0x01,0x39,0x77,0x38,0x38,0x00,0x64,0x03,0x15,0,0,0,0,0,0}
    };
    const unsigned brightness[8]={0,1,3,12,21,31,127,255};
    for(unsigned f=0;f<3;f++)for(unsigned color=0;color<3;color++)
        for(unsigned a=0;a<8;a++)for(unsigned b=0;b<8;b++)one(frames[f],color,brightness[a],brightness[b],0);
    one(frames[0],2,255,0,1);
    printf("Numeric frame parity PASS:%u checks; actual device.c capture;577 payload/restore pairs\n",numeric_checks);
    return 0;
}
