/* Cold-boot caller hook only: append private registration after all stock initialization. */
#include "hid_runtime.h"
#ifndef PWNRING_SELECT_STOCK17_SERVICES_ABI
#error Select only with the exact caller/native-init ordering checks
#endif
uint32_t pwn_stock17_services_initialize(void){
    uint32_t result=((uint32_t (*)(void))(uintptr_t)0x82d7f5)();
    (void)qring_hid_register(0);
    return result;
}
