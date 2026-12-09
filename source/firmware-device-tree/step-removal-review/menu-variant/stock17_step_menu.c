/* Isolated stock17 menu variant; not canonical selection or step retirement. */
#include <stdint.h>
#ifndef PWNRING_SELECT_STOCK17_MENU_ABI
#error Select only with the exact stock17 menu-site and return-flag checks
#endif
#ifndef PWNRING_NO_HEART_MENU
#error Explicit heart-menu removal selection required
#endif
#ifndef PWNRING_NO_STEP_MENU
#error Explicit step-menu removal selection required
#endif
/* Caller stores R0 then applies its existing4/6 normalization. */
__attribute__((naked)) uint32_t pwn_stock17_menu_next(void){
    __asm volatile(
        "adds r0, r0, #1\n"
        "uxtb r0, r0\n"
        "cmp r0, #2\n"
        "beq 1f\n"
        "cmp r0, #3\n"
        "bne 2f\n"
        "1: movs r0, #5\n"
        "2: bx lr\n");
}
/* R5 is native20dbb4; the caller BEQ consumes the finalCMP R0,#0 flags. */
__attribute__((naked)) uint32_t pwn_stock17_menu_restore(void){
    __asm volatile(
        "ldrb r0, [r5, #5]\n"
        "cmp r0, #2\n"
        "beq 1f\n"
        "cmp r0, #3\n"
        "bne 2f\n"
        "1: movs r0, #5\n"
        "strb r0, [r5, #5]\n"
        "2: cmp r0, #0\n"
        "bx lr\n");
}
