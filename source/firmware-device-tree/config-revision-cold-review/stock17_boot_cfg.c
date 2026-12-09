/* Isolated extension of the exact stock17 cold-boot wrapper. */
#include "private_store.h"
#include "event_queue.h"
#include "config_revision.h"
#if !defined(PWNRING_SELECT_STOCK17_BOOT_ABI) || !defined(PWNRING_SELECT_CFG_COLD_REVISION)
#error Select only with exact stock17 cold-start, private-span and revision checks
#endif
extern struct pwn_cfg_revision UNBOUND_pwn_cfg_revision_state;
_Static_assert(sizeof(struct pwn_private_store)==2124,"Pinned private prefix/state layout");
_Static_assert(sizeof(struct pwn_cfg_revision)==8,"Pinned revision state");

struct pwn_private_store *runtime_private_store_port(void)
{
    if (*(volatile const uint32_t *)(uintptr_t)0x826730!=0x64ac ||
        (uintptr_t)&runtime_event_queue_storage!=0x20e87c) return 0;
    struct pwn_private_store *store=(struct pwn_private_store *)(uintptr_t)0x20e030;
    return store->ready==0x50575231u ? store : 0;
}

void pwn_stock17_ram_initialize(void)
{
    ((void (*)(void))(uintptr_t)0x826451)();
    struct pwn_private_store *store=(struct pwn_private_store *)(uintptr_t)0x20e030;
    if (pwn_private_initialize(store) && runtime_private_store_port()==store)
        (void)pwn_cfg_boot_init(&UNBOUND_pwn_cfg_revision_state);
}
