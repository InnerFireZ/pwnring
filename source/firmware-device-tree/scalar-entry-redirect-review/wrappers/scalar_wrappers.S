#ifndef PWNRING_SELECT_STOCK17_SCALAR_CONFIG_ABI
#error Select only with exact stock17 scalar-entry and return-observable checks
#endif
#if !defined(__arm__) || !defined(__thumb__) || !defined(__ARM_ARCH_6M__)
#error These wrappers require the qualified Cortex-M0 Thumb target
#endif
/* State is deliberately unresolved/unallocated. Genuine boot ownership is
   separate. Each call owns its8-byte writer on its own aligned stack frame. */
.syntax unified
.cpu cortex-m0plus
.thumb
.extern UNBOUND_pwn_cfg_revision_state
.type UNBOUND_pwn_cfg_revision_state,%object
.extern pwn_cfg_write_begin
.extern pwn_cfg_write_commit
.section .text.pwn_cfg_scalar_wrappers,"ax",%progbits
.balign 4
.global pwn_cfg_scalar0_write
.type pwn_cfg_scalar0_write,%function
.thumb_func
pwn_cfg_scalar0_write:
 mrs r1,apsr
 push {r0,r1,r2,r3,r4,r5,r6,lr}
 movs r6,#0
 b .Lbody
.size pwn_cfg_scalar0_write,.-pwn_cfg_scalar0_write

.global pwn_cfg_scalar12_write
.type pwn_cfg_scalar12_write,%function
.thumb_func
pwn_cfg_scalar12_write:
 mrs r1,apsr
 push {r0,r1,r2,r3,r4,r5,r6,lr}
 movs r6,#12
.Lbody:
 mov r0,r12
 push {r0}
 mov r4,sp
 ldr r5,[r4,#4]
 /* Align both incomingSP mod8=0/4 before any C-core call. R4 retains the
    unaligned-frame anchor; SP then owns only this invocation's8-byte writer. */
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
 /* Always perform the original direct write, including failed tracking.
    The core has restored the incoming mask before reaching this store. */
 strb r5,[r1,r6]
 beq .Ldone
 ldr r0,.Lstate
 ldr r1,[sp]
 ldr r2,[sp,#4]
 bl pwn_cfg_write_commit
.Ldone:
 mov sp,r4
 pop {r0}
 mov r12,r0
 cmp r6,#0
 beq .Lcmp_flags
 ldr r1,[sp,#4]
 msr apsr_nzcvq,r1
 b .Lrestore
.Lcmp_flags:
 ldr r0,[sp]
 cmp r0,#0
.Lrestore:
 pop {r0,r1,r2,r3,r4,r5,r6}
 pop {r1}
 mov lr,r1
 ldr r1,.Lconfig
 bx lr
.size pwn_cfg_scalar12_write,.-pwn_cfg_scalar12_write
.balign 4
.Lstate: .word UNBOUND_pwn_cfg_revision_state
.Lconfig: .word 0x20dbc0
