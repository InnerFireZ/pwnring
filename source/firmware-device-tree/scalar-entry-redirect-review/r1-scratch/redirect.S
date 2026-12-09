/* Isolated mechanics option: incomingR1 is dead in both original setters.
   Providers remain UNDEFINED and must take onlyR0 and restore nativeR1. */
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
.section .trampoline0,"ax",%progbits
.balign 4
.global trampoline0
.thumb_func
trampoline0:
 ldr r1,1f
 bx r1
1: .word UNBOUND_scalar0_mutation
.size trampoline0,.-trampoline0
.section .trampoline12,"ax",%progbits
.balign 4
.global trampoline12
.thumb_func
trampoline12:
 ldr r1,1f
 bx r1
1: .word UNBOUND_scalar12_mutation
.size trampoline12,.-trampoline12
