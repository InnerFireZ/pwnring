#ifndef PWNRING_RUNTIME_EVENT_QUEUE_H
#define PWNRING_RUNTIME_EVENT_QUEUE_H
#include "platform.h"
enum event_queue_result { EVENT_BLOCKED=0, EVENT_COPIED=1, EVENT_STALE=2, EVENT_WAKE_UNKNOWN=3 };
struct runtime_event_queue {
    struct runtime_event events[16];
    uint32_t read,count,epoch,fault,fault_pending,epoch_exhausted;
};
extern struct runtime_event_queue runtime_event_queue_storage;
/* Selected APP port refuses unsupported exception/masked contexts; caller faults on failure. */
int runtime_queue_wakeup_request(void);
/* Cold boot only, before callbacks and with fresh runtime/ownership state. */
void event_queue_boot_init(struct runtime_event_queue *);
enum event_queue_result event_queue_push(struct runtime_event_queue *,const struct runtime_event *);
/* Atomically advance epoch AND enqueue the verified lifecycle snapshot. */
enum event_queue_result event_queue_lifecycle(struct runtime_event_queue *,const struct runtime_event *,uint32_t expected_epoch,uint32_t *new_epoch);
/* Sole application consumer: pop into owned storage, then dispatch before the next pop. */
int event_queue_pop(struct runtime_event_queue *,struct runtime_event *);
uint32_t event_queue_epoch(struct runtime_event_queue *);
void event_queue_mark_fault(struct runtime_event_queue *);
int event_queue_take_fault(struct runtime_event_queue *);
#endif
