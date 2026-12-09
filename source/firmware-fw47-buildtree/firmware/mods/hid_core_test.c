#include "hid_core.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

static int zero(const uint8_t r[8]) {
    for(unsigned i=0;i<8;i++)if(r[i])return 0;
    return 1;
}
static void crc_fix(uint8_t *p,size_t size) {
    unsigned crc=0xffff;
    for(unsigned i=0;i<size;i++) {
        if(i==38 || i==39)continue;
        crc^=p[i];for(unsigned j=0;j<8;j++)crc=(crc>>1)^((crc&1)?0xa001:0);
    }
    p[38]=(uint8_t)crc;p[39]=(uint8_t)(crc>>8);
}
int main(int argc,char **argv) {
    assert(argc==4);
    uint8_t profile[ORBIT_HID_PROFILE+1],bad[ORBIT_HID_PROFILE+1],report[8];
    FILE *f=fopen(argv[1],"rb");assert(f);
    size_t size=fread(profile,1,sizeof(profile),f);assert(!ferror(f));fclose(f);
    assert(size==58 && orbit_hid_valid(profile,size));
    assert(!orbit_hid_valid(NULL,size));
    for(unsigned n=0;n<size;n++)assert(!orbit_hid_valid(profile,n));
    profile[size]=0;assert(!orbit_hid_valid(profile,size+1));
    for(unsigned i=0;i<size;i++)for(unsigned bit=0;bit<8;bit++) {
        memcpy(bad,profile,size);bad[i]^=(uint8_t)(1u<<bit);assert(!orbit_hid_valid(bad,size));
    }
    const unsigned invalid_offsets[]={4,5,6,7,8,31,32,34,40,41,42,52};
    const uint8_t invalid_values[]={2,0,0,24,' ',1,0,0,0,16,0,3};
    for(unsigned i=0;i<sizeof(invalid_values);i++) {
        memcpy(bad,profile,size);bad[invalid_offsets[i]]=invalid_values[i];crc_fix(bad,size);
        assert(!orbit_hid_valid(bad,size));
    }
    memcpy(bad,profile,size);bad[17]=' ';crc_fix(bad,size);assert(!orbit_hid_valid(bad,size));
    struct orbit_hid h;orbit_hid_init(&h);
    assert(!orbit_hid_enter(&h));assert(!strcmp(orbit_hid_name(&h),"ORBIT_1337"));
    assert(orbit_hid_load(&h,profile,size));assert(orbit_hid_enter(&h));
    assert(!strcmp(orbit_hid_name(&h),"ORBIT_KEYS"));assert(!orbit_hid_load(&h,profile,size));
    assert(!orbit_hid_arm(&h));assert(!orbit_hid_start(&h,0));
    orbit_hid_connected(&h,1);assert(!orbit_hid_arm(&h));
    assert(orbit_hid_poll(&h,0,report) && zero(report));orbit_hid_sent(&h,0);
    assert(orbit_hid_arm(&h));assert(orbit_hid_start(&h,0));assert(!orbit_hid_start(&h,0));
    unsigned presses=0,releases=0;int held=0;
    uint8_t expected_mod[]={2,0,2,1,0}, expected_key[]={4,4,30,15,40};
    for(unsigned now=0;now<=1000;now++)if(orbit_hid_poll(&h,now,report)) {
        if(zero(report)){assert(held);held=0;releases++;}
        else {assert(!held && presses<5);assert(report[0]==expected_mod[presses] && report[2]==expected_key[presses]);held=1;presses++;}
        orbit_hid_sent(&h,now);
    }
    assert(presses==5 && releases==5 && h.status==HID_DONE && !h.armed);
    assert(!orbit_hid_start(&h,1000));
    /* Unaccepted reports are retried unchanged; no subsequent key is emitted. */
    assert(orbit_hid_arm(&h));assert(orbit_hid_start(&h,2000));
    assert(orbit_hid_poll(&h,2000,report) && report[2]==4);
    assert(orbit_hid_poll(&h,2500,report) && report[2]==4);
    orbit_hid_sent(&h,2500);assert(!orbit_hid_poll(&h,2539,report));
    assert(orbit_hid_poll(&h,2540,report) && zero(report));
    assert(orbit_hid_poll(&h,2800,report) && zero(report));
    orbit_hid_cancel(&h);assert(!h.armed && !h.running);
    assert(orbit_hid_poll(&h,2801,report) && zero(report));orbit_hid_sent(&h,2801);
    assert(!orbit_hid_poll(&h,2802,report));
    /* Disconnect during key-down cannot resume; reconnect begins with neutral. */
    assert(orbit_hid_arm(&h));assert(orbit_hid_start(&h,3000));
    assert(orbit_hid_poll(&h,3000,report));orbit_hid_sent(&h,3000);
    orbit_hid_connected(&h,0);assert(!orbit_hid_poll(&h,3040,report));assert(!h.running);
    orbit_hid_connected(&h,1);assert(orbit_hid_poll(&h,3100,report) && zero(report));
    orbit_hid_sent(&h,3100);assert(!orbit_hid_start(&h,3101));
    /* Millisecond rollover and a stalled transport watchdog. */
    assert(orbit_hid_arm(&h));assert(orbit_hid_start(&h,UINT32_MAX-10));
    assert(orbit_hid_poll(&h,UINT32_MAX-10,report));orbit_hid_sent(&h,UINT32_MAX-10);
    assert(!orbit_hid_poll(&h,10,report));assert(orbit_hid_poll(&h,29,report) && zero(report));
    assert(orbit_hid_poll(&h,65000,report) && zero(report));assert(h.status==HID_ERROR && !h.running);
    orbit_hid_sent(&h,65000);orbit_hid_exit(&h);
    assert(!strcmp(orbit_hid_name(&h),"ORBIT_1337"));
    orbit_hid_init(&h);assert(!h.length && !h.mode && !h.armed);
    assert(orbit_hid_led(HID_READY,0)==1 && orbit_hid_led(HID_READY,100)==0);
    assert(orbit_hid_led(HID_READY,200)==1 && orbit_hid_led(HID_READY,280)==0);
    assert(orbit_hid_led(HID_READY,3000)==1);
    assert(orbit_hid_led(HID_RUNNING,1000)==1 && orbit_hid_led(HID_RUNNING,1100)==0);
    assert(orbit_hid_led(HID_DONE,250)==1 && orbit_hid_led(HID_DONE,350)==0);
    assert(orbit_hid_led(HID_ERROR,600)==2 && orbit_hid_led(HID_ERROR,900)==0);
    /* Bounded malformed inputs under address/undefined-behavior sanitizers. */
    unsigned random=1;
    for(unsigned n=0;n<10000;n++) {
        random=random*1664525u+1013904223u;size_t len=random%sizeof(bad);
        for(unsigned j=0;j<len;j++){random=random*1664525u+1013904223u;bad[j]=(uint8_t)(random>>24);}
        (void)orbit_hid_valid(bad,len);
    }
    /* Compile-size promises are checked against the same receiver and runner. */
    for(unsigned fixture=2;fixture<4;fixture++) {
        f=fopen(argv[fixture],"rb");assert(f);size=fread(profile,1,sizeof(profile),f);assert(!ferror(f));fclose(f);
        unsigned count=fixture==2?500:512;
        assert(size==40+count*3 && orbit_hid_valid(profile,size));
        orbit_hid_init(&h);assert(orbit_hid_load(&h,profile,size));assert(orbit_hid_enter(&h));
        orbit_hid_connected(&h,1);assert(orbit_hid_poll(&h,0,report) && zero(report));orbit_hid_sent(&h,0);
        assert(orbit_hid_arm(&h));assert(orbit_hid_start(&h,0));presses=0;releases=0;
        for(unsigned now=0;now<=45000;now++)if(orbit_hid_poll(&h,now,report)) {
            if(zero(report))releases++;else {assert(report[0]==0 && report[2]==4);presses++;}
            orbit_hid_sent(&h,now);
        }
        assert(presses==count && releases==count && h.status==HID_DONE);
    }
    printf("HID core PASS: Java profiles through512characters, validation, key releases, cancellation, reconnect, timing, LEDs; state=%zu bytes\n",sizeof(h));
    return 0;
}
