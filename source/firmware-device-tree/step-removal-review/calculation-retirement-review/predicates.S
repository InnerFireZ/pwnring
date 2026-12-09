/* Offline proof only: exact stock17 predicates plus retained smoothing. */
.syntax unified
.cpu cortex-m0plus
.thumb
.section .text.predicate_f240,"ax",%progbits
.global predicate_f240
.thumb_func
predicate_f240:
 movs r2, #220
 lsls r2, r2, #2
 cmp r0, r2
 blt 1f
 cmp r1, #5
 blt 1f
 movs r0, #1
 bx lr
1:
 movs r0, #0
 bx lr
.size predicate_f240, .-predicate_f240
/* Preserve the externally observed EWMA before returning the interval predicate. */
.section .text.predicate_f0e8_smoothing,"ax",%progbits
.global predicate_f0e8_smoothing
.thumb_func
predicate_f0e8_smoothing:
 push {r3,r4,r5,r6,r7,lr}
 ldr r4, 3f
 mov r5,r0
 ldr r0,[r4,#64]
 mov r7,r1
 lsls r1,r0,#3
 subs r0,r1,r0
 lsls r1,r5,#1
 adds r1,r5,r1
 adds r0,r0,r1
 movs r1,#10
 bl native_divmod
 lsls r1,r0,#1
 str r0,[r4,#64]
 cmp r7,#5
 blt 2f
 movs r0,#1
 pop {r3,r4,r5,r6,r7,pc}
2:
 movs r0,#0
 pop {r3,r4,r5,r6,r7,pc}
 .balign 4
3:
 .word 0x20dbe8
.size predicate_f0e8_smoothing, .-predicate_f0e8_smoothing
