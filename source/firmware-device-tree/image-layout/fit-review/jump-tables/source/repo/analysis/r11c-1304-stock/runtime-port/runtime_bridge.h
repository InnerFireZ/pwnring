#ifndef PWNRING_RUNTIME_BRIDGE_H
#define PWNRING_RUNTIME_BRIDGE_H
#include "event_queue.h"
/* Cold boot, before producers; runtime anchor/owner state must also be fresh. */
void qring_runtime_queue_boot_init(void);
/* Producer supplies the controller-ordered snapshot and its previously captured epoch.
   This is the ONLY lifecycle route: advance+copy is atomic, never consumer relabeling. */
enum event_queue_result qring_runtime_lifecycle_produce(const uint8_t message[8],uint32_t expected_epoch,const uint8_t peer[7],uint32_t *new_epoch);
/* APP IO only, after an actual wakeup; drains at most one queue capacity per call. */
unsigned qring_runtime_dispatch_queued(void);
#endif
