/* Exact stock17 menu sites only; select with the pinned named heart-source receipt. */
#include <stdint.h>
#ifndef PWNRING_SELECT_STOCK17_MENU_ABI
#error Select only with the exact stock17 menu-site and return-flag checks
#endif
#ifndef PWNRING_NO_HEART_MENU
#error Explicit heart-menu removal selection required
#endif

/* 83b224: replaces increment/uxtb; original caller stores R0 and normalizes4/6. */
__attribute__((naked)) uint32_t pwn_stock17_menu_next(void){
    __asm volatile(
        "adds r0, r0, #1\n"
        "uxtb r0, r0\n"
        "cmp r0, #3\n"
        "bne 1f\n"
        "movs r0, #5\n"
        "1: bx lr\n");
}

/* 83b24e: R5 is the stock20dbb4 base; caller's BEQ consumes returned CMP0 flags. */
__attribute__((naked)) uint32_t pwn_stock17_menu_restore(void){
    __asm volatile(
        "ldrb r0, [r5, #5]\n"
        "cmp r0, #3\n"
        "bne 1f\n"
        "movs r0, #5\n"
        "strb r0, [r5, #5]\n"
        "1: cmp r0, #0\n"
        "bx lr\n");
}
