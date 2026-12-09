/* Exact stock17 APP fields; native CONNECT forwarding must precede APP-ready checks. */
#include "platform.h"
#ifndef PWNRING_SELECT_STOCK17_LINK_ABI
#error Select only after pinned stock17 updater/order checks
#endif
unsigned runtime_connection(void){return *(volatile const uint8_t *)(uintptr_t)0x209bde;}
unsigned runtime_link(void){return *(volatile const uint8_t *)(uintptr_t)0x209bdd;}
void runtime_disconnect(unsigned connection){
    if(connection<255)((void (*)(unsigned))(uintptr_t)0x83c4a7)(connection);
}
