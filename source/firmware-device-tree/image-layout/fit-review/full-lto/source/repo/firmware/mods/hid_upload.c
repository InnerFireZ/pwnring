#include "hid_upload.h"
static unsigned word(const uint8_t *p) { return p[0] | ((unsigned)p[1]<<8); }
unsigned orbit_upload_command(struct orbit_upload *u,struct orbit_hid *h,const uint8_t p[16],int owner) {
    if(!p || !u || !h)return 2;
    unsigned sum=0;for(unsigned i=0;i<15;i++)sum+=p[i];
    if(p[0]!=0x72 || p[1]!=0xf3 || (sum&255)!=p[15] || word(p+3)==0)return 2;
    if(!owner)return 4;
    if(h->mode || h->running || h->neutral)return 3;
    unsigned size=word(p+5);
    if(p[2]==1) {
        if(size<ORBIT_HID_HEADER+3 || size>ORBIT_HID_PROFILE || p[7]!=1)return 2;
        h->length=0;h->armed=0;h->status=HID_IDLE;
        u->expected=(uint16_t)size;u->received=0;u->active=1;return 0;
    }
    if(p[2]==2) {
        unsigned n=p[7];
        if(!u->active || !n || n>7 || size>u->expected || n>u->expected-size)return 2;
        if(size!=u->received) {
            if(size+n!=u->received)return 3;
            for(unsigned i=0;i<n;i++)if(h->profile[size+i]!=p[8+i])return 3;
            return 0;
        }
        for(unsigned i=0;i<n;i++)h->profile[size+i]=p[8+i];
        u->received+=(uint16_t)n;return 0;
    }
    if(p[2]==3) {
        if(!u->active || u->received!=u->expected)return 3;
        u->active=0;
        if(!orbit_hid_load(h,h->profile,u->expected))return 2;
        return 0;
    }
    return 1;
}
