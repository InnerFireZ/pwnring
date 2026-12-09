/* Test-only storage. Production placement is deliberately not selected. */
#include "event_queue.h"
#include "config_revision.h"
struct runtime_event_queue runtime_event_queue_storage;
struct pwn_cfg_revision UNBOUND_pwn_cfg_revision_state;
_Static_assert(sizeof(runtime_event_queue_storage)==600,"Queue ABI");
