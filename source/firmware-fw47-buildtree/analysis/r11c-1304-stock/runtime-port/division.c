#include <stdint.h>
uint64_t __aeabi_uidivmod(uint32_t numerator,uint32_t denominator){
    uint32_t quotient=0,remainder=0;
    /* Callers must supply a nonzero denominator. Defined fault value, no recursion. */
    if(!denominator)return ((uint64_t)numerator<<32)|UINT32_MAX;
    for(unsigned bit=32;bit;){
        bit--;uint32_t carry=remainder>>31;
        remainder=(remainder<<1)|((numerator>>bit)&1);
        if(carry||remainder>=denominator){remainder-=denominator;quotient|=(uint32_t)1<<bit;}
    }
    return ((uint64_t)remainder<<32)|quotient;
}
uint32_t __aeabi_uidiv(uint32_t numerator,uint32_t denominator){return (uint32_t)__aeabi_uidivmod(numerator,denominator);}
