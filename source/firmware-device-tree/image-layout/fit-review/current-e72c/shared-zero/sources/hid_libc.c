#include <stdint.h>
#include <stddef.h>
/* Volatile loops prevent the compiler emitting recursive calls to these helpers. */
__attribute__((used)) void __aeabi_memclr4(void *dest,size_t size){volatile uint8_t *p=dest;while(size--)*p++=0;}
__attribute__((used)) void __aeabi_memcpy(void *dest,const void *source,size_t size){volatile uint8_t *d=dest;const volatile uint8_t *s=source;while(size--)*d++=*s++;}
#ifndef ORBIT_LIBC_TEST
/* Stock83eeaa returns quotient r0 and remainder r1 (verified tail83efbe..83efc8). */
__attribute__((naked)) void __aeabi_uidivmod(void){
    __asm volatile("ldr r3, 1f\nbx r3\n.p2align 2\n1: .word 0x83eeab");
}
void __aeabi_uidiv(void) __attribute__((alias("__aeabi_uidivmod")));
#endif

void __aeabi_memclr(void *,size_t) __attribute__((alias("__aeabi_memclr4")));
