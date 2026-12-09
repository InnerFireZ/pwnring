#include "event_queue.h"
#include <stddef.h>
_Static_assert(sizeof(struct runtime_event)==36,"Copied event size");
_Static_assert(sizeof(struct runtime_event_queue)==600,"Private queue storage budget");
/* The linker must place this NOBITS section in verified private RAM. */
struct runtime_event_queue runtime_event_queue_storage __attribute__((section(".bss.pwn_event_queue"),aligned(4)));
static void fault_locked(struct runtime_event_queue *q){q->read=q->count=0;q->fault=q->fault_pending=1;}
static enum event_queue_result wake(struct runtime_event_queue *q,enum event_queue_result result){
    if(runtime_queue_wakeup_request())return result;
    uint32_t mask=runtime_irq_lock();fault_locked(q);runtime_irq_unlock(mask);
    /* A previous wakeup may already have delivered an event: this is not rollback. */
    return EVENT_WAKE_UNKNOWN;
}
void event_queue_boot_init(struct runtime_event_queue *q){
    uint32_t mask=runtime_irq_lock();uint8_t *p=(uint8_t *)q;
    for(unsigned i=0;i<sizeof(*q);i++)p[i]=0;
    runtime_irq_unlock(mask);
}
static int global_event(unsigned kind){return kind==RUNTIME_STACK_READY||kind==RUNTIME_PAIR_APPLIED||kind==RUNTIME_HOLD;}
enum event_queue_result event_queue_push(struct runtime_event_queue *q,const struct runtime_event *e){
    if(!q||!e||e->kind>RUNTIME_CONTROL||(e->kind==RUNTIME_GAP&&e->data[2]==2&&!e->data[3]))return EVENT_BLOCKED;
    uint32_t mask=runtime_irq_lock();
    if(!global_event(e->kind)&&e->epoch!=q->epoch){runtime_irq_unlock(mask);return EVENT_STALE;}
    if(q->fault||q->epoch_exhausted||q->count==16){fault_locked(q);runtime_irq_unlock(mask);return wake(q,EVENT_BLOCKED);}
    q->events[(q->read+q->count)&15]=*e;q->count++;
    runtime_irq_unlock(mask);return wake(q,EVENT_COPIED);
}
enum event_queue_result event_queue_lifecycle(struct runtime_event_queue *q,const struct runtime_event *e,uint32_t expected,uint32_t *next){
    if(!q||!e||!next||e->kind!=RUNTIME_GAP||e->data[2]!=2||e->data[3]||
       (e->data[5]!=0&&e->data[5]!=2)||e->conn!=e->data[4]||(e->data[5]==2&&!e->peer_valid))return EVENT_BLOCKED;
    uint32_t mask=runtime_irq_lock();
    if(expected!=q->epoch){runtime_irq_unlock(mask);return EVENT_STALE;}
    if(q->epoch_exhausted||q->epoch==UINT32_MAX){q->epoch_exhausted=1;fault_locked(q);*next=q->epoch;runtime_irq_unlock(mask);return wake(q,EVENT_BLOCKED);}
    *next=++q->epoch;
    if(q->fault||q->count==16){fault_locked(q);runtime_irq_unlock(mask);return wake(q,EVENT_BLOCKED);}
    unsigned slot=(q->read+q->count)&15;q->events[slot]=*e;q->events[slot].epoch=*next;q->count++;
    runtime_irq_unlock(mask);return wake(q,EVENT_COPIED);
}
int event_queue_pop(struct runtime_event_queue *q,struct runtime_event *out){
    if(!q||!out)return 0;
    uint32_t mask=runtime_irq_lock();
    if(q->fault_pending){
        uint8_t *p=(uint8_t *)out;for(unsigned i=0;i<sizeof(*out);i++)p[i]=0;
        out->kind=RUNTIME_FAULT;out->epoch=q->epoch;q->fault_pending=0;runtime_irq_unlock(mask);return 1;
    }
    if(q->fault||!q->count){runtime_irq_unlock(mask);return 0;}
    *out=q->events[q->read];q->read=(q->read+1)&15;q->count--;
    runtime_irq_unlock(mask);return 1;
}
uint32_t event_queue_epoch(struct runtime_event_queue *q){uint32_t mask=runtime_irq_lock();uint32_t epoch=q->epoch;runtime_irq_unlock(mask);return epoch;}
void event_queue_mark_fault(struct runtime_event_queue *q){uint32_t mask=runtime_irq_lock();fault_locked(q);runtime_irq_unlock(mask);(void)wake(q,EVENT_BLOCKED);}
int event_queue_take_fault(struct runtime_event_queue *q){uint32_t mask=runtime_irq_lock();int fault=q->fault!=0;q->fault=q->fault_pending=0;runtime_irq_unlock(mask);return fault;}
