#ifndef PWNRING_PRIVATE_STORE_H
#define PWNRING_PRIVATE_STORE_H
#include "hid_runtime.h"
/* ARM layout:8-byte anchor,8-byte former alignment gap,2128-byte state.
 * Queue600B is separate; selected target addresses are in stock17_boot.c. */
struct pwn_private_store {
    struct runtime_anchor anchor;
    uint32_t allocated,ready;
    struct orbit_runtime state;
};
/* Selected stock17 provider requires exact expanded BSS/queue placement and cold init.
 * Generic fixtures may substitute it; never use stock/heap/old-model RAM. */
struct pwn_private_store *runtime_private_store_port(void);
void pwn_stock17_ram_initialize(void); /* Selected stock17 cold-boot call-site replacement only. */
/* Cold boot BEFORE callbacks only. Requires already-zero private+queue storage;
 * never clears dirty/live state or restarts an exhausted epoch. */
int pwn_private_initialize(struct pwn_private_store *);
#endif
