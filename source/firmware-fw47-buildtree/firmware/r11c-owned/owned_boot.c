#include "owned_app.h"
#include "owned_boot.h"
#include "private_store.h"
#include "event_queue.h"

/* Real C-owned BSS, initialized by the SDK ram_init before common_main/main.
 * No address from the original application's BSS is read or repurposed. */
static struct pwn_private_store owned_private;
volatile uint32_t pwn_owned_startup_phase;

struct pwn_private_store *runtime_private_store_port(void)
{
    uint32_t phase = pwn_owned_startup_phase;
    return phase == PWN_OWNED_STORAGE_READY ||
           phase == PWN_OWNED_APP_INIT_ACCEPTED ? &owned_private : 0;
}

int pwn_owned_boot_init(void)
{
    uint32_t previous = runtime_irq_lock();
    if (pwn_owned_startup_phase != PWN_OWNED_COLD) {
        runtime_irq_unlock(previous);
        return 0;
    }
    pwn_owned_startup_phase = PWN_OWNED_INITIALIZING;
    /* This first verifies BOTH the private store and existing600B queue are
     * zero. Dirty/live state is rejected, never cleared into a fresh epoch. */
    if (!pwn_private_initialize(&owned_private)) {
        pwn_owned_startup_phase = PWN_OWNED_STORAGE_FAILED;
        runtime_irq_unlock(previous);
        return 0;
    }
    event_queue_boot_init(&runtime_event_queue_storage);
    pwn_owned_startup_phase = PWN_OWNED_STORAGE_READY;
    runtime_irq_unlock(previous);
    return 1;
}
