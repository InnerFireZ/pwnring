#include "runtime_bridge.h"
#include "hid_runtime.h"
void qring_runtime_queue_boot_init(void){event_queue_boot_init(&runtime_event_queue_storage);}
uint32_t runtime_current_epoch(void){return event_queue_epoch(&runtime_event_queue_storage);}
int runtime_enqueue_event(const struct runtime_event *e){
    enum event_queue_result result=event_queue_push(&runtime_event_queue_storage,e);
    /* STALE is discarded; UNKNOWN may already be consumed. Neither permits retry. */
    return result!=EVENT_BLOCKED;
}
void runtime_mark_queue_fault(void){event_queue_mark_fault(&runtime_event_queue_storage);}
int runtime_take_queue_fault(void){return event_queue_take_fault(&runtime_event_queue_storage);}
enum event_queue_result qring_runtime_lifecycle_produce(const uint8_t message[8],uint32_t expected,const uint8_t peer[7],uint32_t *next){
    if(!message)return EVENT_BLOCKED;
    struct runtime_event event={0};event.kind=RUNTIME_GAP;event.conn=message[4];event.peer_valid=peer!=0;
    /* Snapshot the mode at production, before EXIT can run ahead of dispatch. */
    struct orbit_runtime *runtime=orbit_runtime_state();
    event.cause=(uint8_t)(message[2]==2&&message[3]==0&&message[5]==2&&runtime&&runtime->security.hid_mode);
    for(unsigned i=0;i<8;i++)event.data[i]=message[i];
    if(peer)for(unsigned i=0;i<7;i++)event.peer[i]=peer[i];
    return event_queue_lifecycle(&runtime_event_queue_storage,&event,expected,next);
}
unsigned qring_runtime_dispatch_queued(void){
    struct runtime_event event;unsigned count=0;
    while(count<16&&event_queue_pop(&runtime_event_queue_storage,&event)){qring_runtime_dispatch(&event);count++;}
    uint32_t mask=runtime_irq_lock();
    int pending=runtime_event_queue_storage.count||runtime_event_queue_storage.fault_pending;
    runtime_irq_unlock(mask);
    if(pending&&!runtime_queue_wakeup_request())runtime_mark_queue_fault();
    return count;
}
