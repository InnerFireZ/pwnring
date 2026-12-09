#include "platform.h"
#ifndef PWNRING_SELECT_STOCK17_GATT_ABI
#error Select only with the pinned stock17/current-unit GATT contract checks
#endif

/* Native registration retains storage; accepted registration may activate later. */
uint8_t runtime_server_register(uint8_t *s,const uint8_t *a,uint16_t n,struct runtime_gatt_callbacks c){
    return ((uint8_t (*)(uint8_t *,const uint8_t *,uint16_t,struct runtime_gatt_callbacks))(uintptr_t)0x83c009)(s,a,n,c);
}
