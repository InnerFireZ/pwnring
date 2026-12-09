#include "platform.h"
#ifndef PWNRING_SELECT_STOCK17_GATT_ABI
#error Select only with the pinned stock17/current-unit GATT contract checks
#endif

/* Native3108 copies the caller bytes before returning acceptance, not delivery. */
uint8_t runtime_server_send(uint8_t c,uint8_t s,uint16_t i,const uint8_t *p,uint16_t n,uint32_t k){
    return ((uint8_t (*)(uint8_t,uint8_t,uint16_t,const uint8_t *,uint16_t,uint32_t))(uintptr_t)0x83c0d3)(c,s,i,p,n,k);
}
