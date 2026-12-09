#include "placement.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
static unsigned checks;
#define C(x) do{assert(x);checks++;}while(0)
static struct pwn_placement s;
static struct pwn_placement_work work,old;
static uint8_t a[16]={3,1,2,3,4,5,6,0x32,3,21},b[16]={3,2,7,8,9,10,11,0x32,4,22};
static void packet(uint8_t p[16],unsigned verb,uint32_t id,unsigned lease){
    memset(p,0,16);p[0]=0x72;p[1]=0xf3;p[2]=9;p[3]=1;p[5]=(uint8_t)verb;
    for(unsigned i=0;i<4;i++)p[6+i]=(uint8_t)(id>>(8*i));
    p[10]=(uint8_t)lease;p[11]=(uint8_t)(lease>>8);
    for(unsigned i=0;i<15;i++)p[15]=(uint8_t)(p[15]+p[i]);
}
static unsigned request(uint32_t epoch,uint32_t now,unsigned verb,uint32_t id,unsigned lease,unsigned flags){
    uint8_t p[16];packet(p,verb,id,lease);return pwn_placement_command(&s,epoch,now,p,flags);
}
static void reset(void){memset(&s,0,sizeof(s));memset(&work,0,sizeof(work));C(pwn_placement_normal(&s,8,a)==0);}
static void show(uint32_t now){C(request(8,now,1,1,5000,0)==0);C(pwn_placement_prepare(&s,8,now,0,&work)==1);}
int main(void){
    reset();show(100);C(s.phase==PLACEMENT_SHOW_PENDING&&s.deadline==5100);
    C(work.frame[2]==0&&work.frame[3]==6&&work.frame[4]==0x4f&&work.frame[5]==0x4f&&work.frame[6]==7);
    C(work.frame[0]==a[0]&&work.frame[1]==a[1]&&work.frame[8]==a[8]);
    C(pwn_placement_submitted(&s,&work,0)==5&&s.phase==PLACEMENT_SHOW_PENDING);
    C(pwn_placement_submitted(&s,&work,1)==0&&s.phase==PLACEMENT_SHOW_SUBMITTED);
    C(pwn_placement_prepare(&s,8,200,0,&old)==0);
    C(request(8,1000,1,1,5000,0)==0&&s.deadline==6000&&pwn_placement_prepare(&s,8,1000,0,&old)==0);
    C(pwn_placement_normal(&s,8,b)==0&&request(8,1200,2,1,0,0)==0);
    C(pwn_placement_prepare(&s,8,1200,0,&work)==2&&!memcmp(work.frame,b,16));
    C(pwn_placement_submitted(&s,&work,0)==5&&s.phase==PLACEMENT_RESTORE_PENDING);
    old=work;C(pwn_placement_normal(&s,8,a)==0);
    C(pwn_placement_submitted(&s,&old,1)==2&&s.phase==PLACEMENT_RESTORE_PENDING);
    C(pwn_placement_prepare(&s,8,1201,0,&work)==2&&!memcmp(work.frame,a,16));
    C(pwn_placement_submitted(&s,&work,1)==0&&s.phase==PLACEMENT_RESTORE_SUBMITTED);
    C(request(8,1202,2,1,0,0)==0&&pwn_placement_prepare(&s,8,1202,0,&work)==0);
    C(request(8,1202,1,1,5000,0)==2);

    reset();C(request(8,0,2,9,0,0)==0&&s.high_water==9);
    C(request(8,1,1,9,5000,0)==2&&request(8,1,1,8,5000,0)==2);
    C(request(8,2,1,10,5000,0)==0);uint32_t deadline=s.deadline;
    C(request(8,3,2,9,0,0)==2&&s.session==10&&s.deadline==deadline&&s.phase==PLACEMENT_SHOW_PENDING);
    C(request(8,4,2,11,0,0)==0&&s.session==10&&s.high_water==11&&s.phase==PLACEMENT_SHOW_PENDING);
    C(request(8,5,1,10,5000,0)==2&&request(8,5,1,11,5000,0)==2);
    C(request(8,6,1,12,5000,0)==0&&s.session==12);

    reset();show(100);old=work;C(request(8,101,1,2,100,0)==0);
    C(pwn_placement_submitted(&s,&old,1)==2&&s.phase==PLACEMENT_SHOW_PENDING);
    C(pwn_placement_prepare(&s,8,200,0,&work)==1);
    C(pwn_placement_prepare(&s,8,201,0,&work)==2&&s.phase==PLACEMENT_RESTORE_PENDING);
    C(request(8,201,1,2,100,0)==2&&pwn_placement_submitted(&s,&old,1)==2);
    C(request(8,202,1,3,5000,0)==0);
    for(unsigned reason=0;reason<4;reason++){
        reset();show(100);old=work;unsigned flag=reason?PLACEMENT_CANCEL:PLACEMENT_BUSY;
        C(pwn_placement_prepare(&s,8,200,flag,&work)==(reason?2u:0u));
        C(s.phase==PLACEMENT_RESTORE_PENDING&&pwn_placement_submitted(&s,&old,1)==2);
        C(request(8,201,1,1,5000,0)==2);
        if(!reason){C(pwn_placement_normal(&s,8,b)==0);C(pwn_placement_prepare(&s,8,202,0,&work)==2&&!memcmp(work.frame,b,16));}
    }
    reset();C(request(8,0,1,1,5000,PLACEMENT_BUSY)==3&&s.phase==PLACEMENT_INACTIVE);
    C(request(8,1,2,1,0,0)==0&&request(8,2,1,1,5000,0)==2);
    reset();show(100);old=work;C(pwn_placement_normal(&s,8,0)==0);
    C(!s.normal_valid&&s.phase==PLACEMENT_INACTIVE);
    C(pwn_placement_submitted(&s,&old,1)==2&&pwn_placement_prepare(&s,8,6000,0,&work)==0);
    C(request(8,6000,1,1,5000,0)==2&&request(8,6000,1,2,5000,0)==3);
    C(pwn_placement_normal(&s,8,b)==0&&request(8,6001,1,2,5000,0)==0);
    C(pwn_placement_prepare(&s,8,6002,PLACEMENT_INVALIDATE_NORMAL,&work)==0&&!s.normal_valid&&s.phase==PLACEMENT_INACTIVE);

    reset();show(100);old=work;C(pwn_placement_prepare(&s,9,200,0,&work)==0&&s.epoch==9&&!s.normal_valid&&s.phase==PLACEMENT_INACTIVE);
    C(pwn_placement_submitted(&s,&old,1)==2&&request(9,201,1,1,5000,0)==3);
    C(pwn_placement_normal(&s,9,b)==0&&request(9,202,1,1,5000,0)==0);
    struct pwn_placement before=s;
    C(request(8,203,1,99,5000,0)==2&&!memcmp(&s,&before,sizeof(s)));
    C(pwn_placement_normal(&s,8,a)==2&&!memcmp(&s,&before,sizeof(s)));
    C(pwn_placement_prepare(&s,8,9000,0,&work)==0&&!memcmp(&s,&before,sizeof(s)));
    C(request(0,204,1,99,5000,0)==2&&!memcmp(&s,&before,sizeof(s)));
    memset(&s,0,sizeof(s));C(pwn_placement_normal(&s,0xffffffffu,a)==0);
    C(request(0xffffffffu,0,1,1,5000,0)==0);before=s;
    C(request(1,1,1,1,5000,0)==2&&!memcmp(&s,&before,sizeof(s)));
    C(pwn_placement_normal(&s,1,b)==2&&!memcmp(&s,&before,sizeof(s)));

    const uint32_t times[]={0,100,0xfffffff0u,0xfffffffeu};const unsigned leases[]={1,2,4999,5000};
    for(unsigned i=0;i<4;i++)for(unsigned j=0;j<4;j++){
        reset();C(request(8,times[i],1,1,leases[j],0)==0);
        C(pwn_placement_prepare(&s,8,times[i]+leases[j]-1,0,&work)==1&&pwn_placement_submitted(&s,&work,1)==0);
        C(pwn_placement_prepare(&s,8,times[i]+leases[j],0,&work)==2);
        C(request(8,times[i]+leases[j],1,1,leases[j],0)==2);
    }
    reset();C(request(8,0,1,0xffffffffu,5000,0)==0);
    C(request(8,1,2,0xffffffffu,0,0)==0&&request(8,2,1,1,5000,0)==2);
    uint8_t p[16];const unsigned badverb[]={0,3,255},badlease[]={0,5001,65535};reset();before=s;
    for(unsigned i=0;i<3;i++){packet(p,badverb[i],1,0);C(pwn_placement_command(&s,8,0,p,0)==2&&!memcmp(&s,&before,sizeof(s)));}
    for(unsigned i=0;i<3;i++){packet(p,1,1,badlease[i]);C(pwn_placement_command(&s,8,0,p,0)==2&&!memcmp(&s,&before,sizeof(s)));}
    packet(p,2,1,1);C(pwn_placement_command(&s,8,0,p,0)==2&&!memcmp(&s,&before,sizeof(s)));
    packet(p,1,0,5000);C(pwn_placement_command(&s,8,0,p,0)==2&&!memcmp(&s,&before,sizeof(s)));
    for(unsigned i=12;i<15;i++)for(unsigned bit=0;bit<8;bit++){packet(p,1,1,5000);p[i]=(uint8_t)(1u<<bit);C(pwn_placement_command(&s,8,0,p,0)==2&&!memcmp(&s,&before,sizeof(s)));}
    C(pwn_placement_command(0,8,0,p,0)==2&&pwn_placement_command(&s,8,0,0,0)==2);
    C(pwn_placement_prepare(0,8,0,0,&work)==0&&pwn_placement_prepare(&s,8,0,0,0)==0);
    C(pwn_placement_submitted(0,&work,1)==2&&pwn_placement_submitted(&s,0,1)==2&&pwn_placement_normal(0,8,a)==2);
    printf("Placement PASS:%u checks;36B state;current-normal restore,ordering,tombstones,lease wrap,busy,cancel,invalidation,submitted-only\n",checks);
    return 0;
}
