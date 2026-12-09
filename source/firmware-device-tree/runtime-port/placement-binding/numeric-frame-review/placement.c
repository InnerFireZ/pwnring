#include "placement.h"
#include <stddef.h>
_Static_assert(sizeof(struct pwn_placement)==36,"Caller-owned placement RAM");
_Static_assert(offsetof(struct pwn_placement_work,frame)%4==0,"Aligned submission frame");
static int showing(const struct pwn_placement *s){return s->phase==PLACEMENT_SHOW_PENDING||s->phase==PLACEMENT_SHOW_SUBMITTED;}
static void close_lease(struct pwn_placement *s){
    if(showing(s))s->phase=s->normal_valid?PLACEMENT_RESTORE_PENDING:PLACEMENT_INACTIVE;
}
static int source_epoch(struct pwn_placement *s,uint32_t epoch){
    if(!s||!epoch||epoch<s->epoch)return 0;
    if(epoch!=s->epoch){
        s->epoch=epoch;s->session=s->high_water=0;
        s->phase=PLACEMENT_INACTIVE;s->normal_valid=0;
    }
    return 1;
}
static int synchronize(struct pwn_placement *s,uint32_t epoch,uint32_t now,unsigned flags){
    if(!source_epoch(s,epoch))return 0;
    if(flags&PLACEMENT_INVALIDATE_NORMAL){s->normal_valid=0;s->phase=PLACEMENT_INACTIVE;}
    else if(flags&(PLACEMENT_BUSY|PLACEMENT_CANCEL)||
            (showing(s)&&(uint32_t)(now-s->deadline)<0x80000000u))close_lease(s);
    return 1;
}
unsigned pwn_placement_normal(struct pwn_placement *s,uint32_t epoch,const uint8_t frame[16]){
    if(!source_epoch(s,epoch))return 2;
    if(!frame){s->normal_valid=0;s->phase=PLACEMENT_INACTIVE;return 0;}
    for(unsigned i=0;i<16;i++)s->normal[i]=frame[i];
    s->normal_valid=1;return 0;
}
unsigned pwn_placement_command(struct pwn_placement *s,uint32_t epoch,uint32_t now,const uint8_t p[16],unsigned flags){
    if(!p)return 2;
    uint32_t id=(uint32_t)p[6]|(uint32_t)p[7]<<8|(uint32_t)p[8]<<16|(uint32_t)p[9]<<24;
    unsigned lease=(unsigned)p[10]|(unsigned)p[11]<<8,verb=p[5];
    if(!id||(p[12]|p[13]|p[14])||
       (verb==PLACEMENT_SHOW?(!lease||lease>PLACEMENT_MAX_LEASE):(verb!=PLACEMENT_RESTORE||lease)))return 2;
    if(!synchronize(s,epoch,now,flags))return 2;
    if(verb==PLACEMENT_RESTORE){
        /* An overtaking RESTORE tombstones its ID without ending another lease. */
        if(id<s->high_water&&id!=s->session)return 2;
        if(id>s->high_water)s->high_water=id;
        if(id==s->session)close_lease(s);
        return 0;
    }
    if(id<=s->high_water&&!(id==s->session&&id==s->high_water&&showing(s)))return 2;
    if(flags&(PLACEMENT_BUSY|PLACEMENT_CANCEL)||!s->normal_valid)return 3;
    if(id>s->high_water){s->session=s->high_water=id;s->phase=PLACEMENT_SHOW_PENDING;}
    s->deadline=now+lease;return 0;
}
unsigned pwn_placement_prepare(struct pwn_placement *s,uint32_t epoch,uint32_t now,unsigned flags,struct pwn_placement_work *work){
    if(!work||!synchronize(s,epoch,now,flags)||flags&PLACEMENT_BUSY||!s->normal_valid)return 0;
    unsigned action=s->phase==PLACEMENT_SHOW_PENDING?PLACEMENT_SHOW:
                    s->phase==PLACEMENT_RESTORE_PENDING?PLACEMENT_RESTORE:0;
    if(!action)return 0;
    work->epoch=s->epoch;work->session=s->session;work->action=(uint8_t)action;
    for(unsigned i=0;i<16;i++)work->frame[i]=s->normal[i];
    if(action==PLACEMENT_SHOW){work->frame[0]=3;work->frame[2]=0;work->frame[3]=6;work->frame[4]=work->frame[5]=0x4f;work->frame[6]=7;work->frame[7]=0x32;for(unsigned i=10;i<16;i++)work->frame[i]=0;}
    return action;
}
unsigned pwn_placement_submitted(struct pwn_placement *s,const struct pwn_placement_work *work,int did_submit){
    if(!s||!work||work->epoch!=s->epoch||work->session!=s->session||
       !((work->action==PLACEMENT_SHOW&&s->phase==PLACEMENT_SHOW_PENDING)||
         (work->action==PLACEMENT_RESTORE&&s->phase==PLACEMENT_RESTORE_PENDING)))return 2;
    if(work->action==PLACEMENT_RESTORE)for(unsigned i=0;i<16;i++)if(work->frame[i]!=s->normal[i])return 2;
    if(!did_submit)return 5;
    s->phase++;return 0;
}
