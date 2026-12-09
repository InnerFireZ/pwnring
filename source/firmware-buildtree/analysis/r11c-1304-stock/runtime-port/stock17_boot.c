/* Exact stock17 private span; package dataword and queue placement are mandatory. */
#include "private_store.h"
#include "event_queue.h"
#ifndef PWNRING_SELECT_STOCK17_BOOT_ABI
#error Select only with the pinned boot/overlay/private-span checks
#endif
_Static_assert(sizeof(struct pwn_private_store)==2124,"Pinned private prefix/state layout");
_Static_assert(0x20e030+2124+600<=0x20ec00,"Private state and queue exceed reserved globals");
struct pwn_private_store *runtime_private_store_port(void){
    if(*(volatile const uint32_t *)(uintptr_t)0x826730!=0x64ac||
       (uintptr_t)&runtime_event_queue_storage!=0x20e87c)return 0;
    struct pwn_private_store *store=(struct pwn_private_store *)(uintptr_t)0x20e030;
    return store->ready==0x50575231u?store:0;
}
void pwn_stock17_ram_initialize(void){
    ((void (*)(void))(uintptr_t)0x826451)();
    (void)pwn_private_initialize((struct pwn_private_store *)(uintptr_t)0x20e030);
}
