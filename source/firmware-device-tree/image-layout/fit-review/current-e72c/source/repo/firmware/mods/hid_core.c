#include "hid_core.h"

static unsigned u16(const uint8_t *p) { return p[0] | ((unsigned)p[1] << 8); }
static uint32_t u32(const uint8_t *p) { return u16(p) | ((uint32_t)u16(p+2) << 16); }

int orbit_hid_valid(const uint8_t *p, size_t size) {
    if (!p || size < ORBIT_HID_HEADER || size > ORBIT_HID_PROFILE) return 0;
    if (p[0]!='O' || p[1]!='H' || p[2]!='I' || p[3]!='D' || p[4]!=1 ||
        p[5]<1 || p[5]>3 || p[6]!=1 || p[7]<1 || p[7]>23) return 0;
    unsigned length=u16(p+32), keys=0; uint32_t duration=0;
    if (!length || length%3 || length+ORBIT_HID_HEADER!=size) return 0;
    for (unsigned i=0;i<24;i++) {
        if (i<p[7]) { if (p[8+i]<32 || p[8+i]>126) return 0; }
        else if (p[8+i]) return 0;
    }
    if (p[8]==' ' || p[8+p[7]-1]==' ') return 0;
#ifdef ORBIT_HID_PROFILE_CRC
    uint16_t crc=ORBIT_HID_PROFILE_CRC(p,size);
#else
    uint16_t crc=0xffff;
    for (unsigned i=0;i<size;i++) {
        if(i==38 || i==39)continue;
        crc^=p[i];
        for (unsigned bit=0;bit<8;bit++)crc=(crc>>1)^((crc&1)?0xa001:0);
    }
#endif
    if(crc!=u16(p+38))return 0;
    for(unsigned i=ORBIT_HID_HEADER;i<size;i+=3) {
        if(p[i]==1) {
            if(p[i+1]>15 || p[i+2]<4 || p[i+2]>82)return 0;
            keys++;duration+=80;
        } else if(p[i]==2) {
            unsigned delay=u16(p+i+1);if(!delay || delay>10000)return 0;duration+=delay;
        } else return 0;
    }
    return keys && duration<=60000 && duration==u32(p+34);
}
void orbit_hid_init(struct orbit_hid *h) {
    uint8_t *p=(uint8_t*)h;for(unsigned i=0;i<sizeof(*h);i++)p[i]=0;
}
int orbit_hid_load(struct orbit_hid *h,const uint8_t *p,size_t size) {
    if(h->mode || h->running || h->neutral || !orbit_hid_valid(p,size))return 0;
    for(unsigned i=0;i<size;i++)h->profile[i]=p[i];
    h->length=(uint16_t)size;h->armed=0;h->status=HID_IDLE;return 1;
}
int orbit_hid_enter(struct orbit_hid *h) {
    if(!h->length || h->mode || h->neutral)return 0;
    h->mode=1;h->armed=0;h->status=HID_IDLE;
    if(h->connected)h->neutral=1;
    return 1;
}
const char *orbit_hid_name(const struct orbit_hid *h) {
    return h->mode?(const char*)h->profile+8:"ORBIT_1337";
}
void orbit_hid_cancel(struct orbit_hid *h) {
    h->running=0;h->armed=0;h->pending=0;h->phase=0;
    if(h->connected)h->neutral=1;
    h->status=HID_CANCELLED;
}
void orbit_hid_exit(struct orbit_hid *h) {
    orbit_hid_cancel(h);h->mode=0;
}
void orbit_hid_connected(struct orbit_hid *h,int authorized_and_subscribed) {
    h->connected=authorized_and_subscribed?1:0;h->running=0;h->armed=0;
    h->pending=0;h->phase=0;h->neutral=h->connected;h->status=HID_IDLE;
}
int orbit_hid_arm(struct orbit_hid *h) {
    if(!h->mode || !h->connected || h->neutral || h->running)return 0;
    h->armed=1;h->status=HID_READY;return 1;
}
int orbit_hid_start(struct orbit_hid *h,uint32_t now) {
    if(!h->armed || !h->connected || h->neutral || h->running)return 0;
    h->armed=0;h->running=1;h->pc=ORBIT_HID_HEADER;h->phase=0;
    h->pending=0;h->started=now;h->due=now;h->status=HID_RUNNING;return 1;
}
int orbit_hid_poll(struct orbit_hid *h,uint32_t now,uint8_t report[8]) {
    if(!h->connected)return 0;
    for(unsigned i=0;i<8;i++)report[i]=0;
    if(h->running && (uint32_t)(now-h->started)>=65000) {
        orbit_hid_cancel(h);h->status=HID_ERROR;
    }
    if(h->neutral){h->pending=1;return 1;}
    if(!h->running || (int32_t)(now-h->due)<0)return 0;
    if(h->phase==1){h->pending=3;return 1;}
    if(h->pc>=h->length){h->running=0;h->status=HID_DONE;return 0;}
    const uint8_t *p=h->profile+h->pc;
    if(p[0]==2){h->pc+=3;h->due=now+u16(p+1);return 0;}
    report[0]=p[1];report[2]=p[2];h->pending=2;return 1;
}
void orbit_hid_sent(struct orbit_hid *h,uint32_t now) {
    if(!h->connected)return;
    if(h->pending==1)h->neutral=0;
    else if(h->pending==2){h->phase=1;h->due=now+40;}
    else if(h->pending==3){h->phase=0;h->pc+=3;h->due=now+40;}
    h->pending=0;
}
unsigned orbit_hid_led(enum orbit_hid_status state,uint32_t elapsed) {
    if(state==HID_READY){unsigned t=elapsed%3000;return (t<80 || (t>=200 && t<280))?1:0;}
    if(state==HID_RUNNING)return elapsed%1000<100?1:0;
    if(state==HID_DONE)return (elapsed<100 || (elapsed>=250 && elapsed<350))?1:0;
    if(state==HID_CANCELLED || state==HID_ERROR)return elapsed<900 && elapsed%300<100?2:0;
    return 0;
}
