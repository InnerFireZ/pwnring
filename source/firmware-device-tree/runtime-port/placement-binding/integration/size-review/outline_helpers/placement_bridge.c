#include "placement_bridge.h"
#include "private_store.h"
#if UINTPTR_MAX==UINT32_MAX
_Static_assert(sizeof(struct orbit_runtime)==2108,"Pinned runtime unchanged");
_Static_assert(sizeof(struct pwn_private_store)==2124,"Pinned prefix unchanged");
#endif
_Static_assert(sizeof(struct pwn_placement_bridge)==44,"36B lease plus generation/attempt latch");
_Static_assert(0x20eb38+sizeof(struct pwn_placement_bridge)==0x20eb64,"Tail end");
_Static_assert(0x20eb64<=0x20ec00,"Existing private tail bounds");
#if defined(PWNRING_PLACEMENT_HOST_FIXTURE)
extern struct pwn_placement_bridge *pwn_placement_host_storage(void);
#elif !defined(PWNRING_SELECT_STOCK17_PLACEMENT_STAGED_ABI)
#error Explicit staged current-target selection required
#endif
__attribute__((noinline)) static struct pwn_placement_bridge *storage(struct orbit_runtime *s){
    if(!s||!s->operational||orbit_runtime_state()!=s)return 0;
#if defined(PWNRING_PLACEMENT_HOST_FIXTURE)
    return pwn_placement_host_storage();
#else
    return (struct pwn_placement_bridge *)(uintptr_t)0x20eb38;
#endif
}
__attribute__((noinline)) static unsigned busy(const struct orbit_runtime *s){
    return s->upload.active||s->hid.mode||s->hid.running||s->hid.neutral||s->intent||s->security.window||s->security.enrolling;
}
__attribute__((noinline)) static void invalidate(struct pwn_placement_bridge *p){
    (void)pwn_placement_normal(&p->lease,p->lease.epoch,0);p->generation=0;
}
void pwn_placement_invalidate(struct orbit_runtime *s){struct pwn_placement_bridge *p=storage(s);if(p)invalidate(p);}
__attribute__((noinline)) static unsigned model(struct pwn_placement_bridge *p,uint32_t epoch){
    uint8_t frame[16];uint32_t generation=0;
    if(!epoch||runtime_placement_model(epoch,frame,&generation)!=1||!generation){invalidate(p);return 3;}
    if(p->generation&&p->generation!=generation)invalidate(p);
    uint32_t previous_epoch=p->lease.epoch;
    if(pwn_placement_normal(&p->lease,epoch,frame)){invalidate(p);return 3;}
    if(epoch!=previous_epoch)p->restore_attempted_session=0;
    p->generation=generation;return 0;
}
__attribute__((noinline)) static unsigned submit(struct pwn_placement_bridge *p,uint32_t epoch,uint32_t now,unsigned flags,const uint8_t *request){
    struct pwn_placement_work work;
    unsigned action=pwn_placement_prepare(&p->lease,epoch,now,flags,&work);
    if(!action)return 0;
    int explicit_match=request&&request[5]==action;
    if(explicit_match)for(unsigned i=0;i<4;i++)if(request[6+i]!=(uint8_t)(work.session>>(8*i)))explicit_match=0;
    if(action==PLACEMENT_SHOW&&!explicit_match)return 0;
    if(action==PLACEMENT_RESTORE){
        if(p->restore_attempted_session==work.session&&!explicit_match)return 0;
        /* One first cleanup attempt; only a new matching command may retry.
         * Mark before calling the backend, including a failed/partial submit. */
        p->restore_attempted_session=work.session;
    }
    return pwn_placement_submitted(&p->lease,&work,runtime_placement_submit(epoch,p->generation,work.frame)==1);
}
unsigned pwn_placement_request(struct orbit_runtime *s,const uint8_t request[16],uint32_t now){
    struct pwn_placement_bridge *p=storage(s);if(!p)return 5;
    unsigned known=model(p,s->epoch),flags=busy(s)?PLACEMENT_BUSY:0;
    unsigned result=pwn_placement_command(&p->lease,s->epoch,now,request,flags);
    if(result)return result;
    if(known)return request[5]==PLACEMENT_SHOW?3:0;
    return submit(p,s->epoch,now,flags,request);
}
void pwn_placement_poll(struct orbit_runtime *s,uint32_t now,unsigned flags){
    struct pwn_placement_bridge *p=storage(s);if(!p||s->epoch!=runtime_current_epoch()||model(p,s->epoch))return;
    if(busy(s))flags|=PLACEMENT_BUSY;
    if(!orbit_runtime_owner(runtime_connection()))flags|=PLACEMENT_CANCEL;
    (void)submit(p,s->epoch,now,flags,0);
}
void pwn_placement_preempt(struct orbit_runtime *s){if(s)pwn_placement_poll(s,s->clock.millis,PLACEMENT_CANCEL);}
