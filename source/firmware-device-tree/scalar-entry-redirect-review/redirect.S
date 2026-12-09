/* Mechanics prototype only. Both mutation providers intentionally UNDEFINED. */
.syntax unified
.cpu cortex-m0plus
.thumb
.global UNBOUND_scalar0_mutation
.type UNBOUND_scalar0_mutation,%function
.global UNBOUND_scalar12_mutation
.type UNBOUND_scalar12_mutation,%function

.section .redirect0,"ax",%progbits
.global redirect0
.thumb_func
redirect0:
 b trampoline0
.size redirect0,.-redirect0
.section .redirect12,"ax",%progbits
.global redirect12
.thumb_func
redirect12:
 b trampoline12
.size redirect12,.-redirect12

/* Push8 preserves alignment; overwrite the saved R1 slot, not live R1.
   POP restores R0 and jumps to the Thumb literal without touching LR/flags. */
.section .trampoline0,"ax",%progbits
.balign 4
.global trampoline0
.thumb_func
trampoline0:
 push {r0,r1}
 ldr r0,1f
 str r0,[sp,#4]
 pop {r0,pc}
.balign 4
1: .word UNBOUND_scalar0_mutation
.size trampoline0,.-trampoline0

.section .trampoline12,"ax",%progbits
.balign 4
.global trampoline12
.thumb_func
trampoline12:
 push {r0,r1}
 ldr r0,1f
 str r0,[sp,#4]
 pop {r0,pc}
.balign 4
1: .word UNBOUND_scalar12_mutation
.size trampoline12,.-trampoline12
