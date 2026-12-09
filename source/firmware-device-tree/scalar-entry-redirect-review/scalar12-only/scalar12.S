#ifndef PWNRING_SELECT_STOCK17_SCALAR_CONFIG_ABI
#error Select only with exact stock17 scalar-entry and return-observable checks
#endif
#if !defined(__arm__) || !defined(__thumb__) || !defined(__ARM_ARCH_6M__)
#error This wrapper requires the qualified Cortex-M0 Thumb target
#endif
/* Isolated size variant. No state allocation or implicit boot init. */
.syntax unified
.cpu cortex-m0plus
.thumb
.extern UNBOUND_pwn_cfg_revision_state
.type UNBOUND_pwn_cfg_revision_state,%object
.extern pwn_cfg_write_begin
.extern pwn_cfg_write_commit
.section .text.pwn_cfg_scalar12_write,"ax",%progbits
.balign 4
.global pwn_cfg_scalar12_write
.type pwn_cfg_scalar12_write,%function
.thumb_func
pwn_cfg_scalar12_write:
 mrs r1,apsr
 push {r0,r1,r2,r3,r4,r5,lr}
 mov r0,r12
 push {r0}
 mov r4,sp
 ldr r5,[r4,#4]
 mov r0,sp
 movs r1,#7
 bics r0,r1
 mov sp,r0
 sub sp,#8
 ldr r0,.Lstate
 mov r1,sp
 bl pwn_cfg_write_begin
 cmp r0,#0
 ldr r1,.Lconfig
 strb r5,[r1,#12]
 beq .Ldone
 ldr r0,.Lstate
 ldr r1,[sp]
 ldr r2,[sp,#4]
 bl pwn_cfg_write_commit
.Ldone:
 mov sp,r4
 pop {r0}
 mov r12,r0
 ldr r1,[sp,#4]
 msr apsr_nzcvq,r1
 pop {r0,r1,r2,r3,r4,r5}
 pop {r1}
 mov lr,r1
 ldr r1,.Lconfig
 bx lr
.size pwn_cfg_scalar12_write,.-pwn_cfg_scalar12_write
.balign 4
.Lstate: .word UNBOUND_pwn_cfg_revision_state
.Lconfig: .word 0x20dbc0
