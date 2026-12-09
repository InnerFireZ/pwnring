/* Reuse the exact stock17 Thumb divide body; retain our defined zero-denominator result. */
#include <stdint.h>
#ifndef PWNRING_SELECT_STOCK17_DIVISION_ABI
#error Select only through the pinned native division ABI check
#endif
uint64_t __aeabi_uidivmod(uint32_t numerator,uint32_t denominator){
    if(!denominator)return ((uint64_t)numerator<<32)|UINT32_MAX;
    return ((uint64_t (*)(uint32_t,uint32_t))(uintptr_t)0x83d57f)(numerator,denominator);
}
uint32_t __aeabi_uidiv(uint32_t numerator,uint32_t denominator){return (uint32_t)__aeabi_uidivmod(numerator,denominator);}
