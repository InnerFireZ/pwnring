/* Isolated fixed two-owner variant; no caller hook or allocation. */
#ifndef PWNRING_SELECT_STOCK17_TWO_OWNER_CONFIG_ABI
#error Select only with exact stock17 bulk/defaults owner and return checks
#endif
#if !defined(__arm__) || !defined(__thumb__) || !defined(__ARM_ARCH_6M__)
#error This prototype requires qualified Cortex-M0 Thumb code
#endif
.syntax unified
.cpu cortex-m0plus
.thumb
.extern UNBOUND_pwn_cfg_revision_state
.type UNBOUND_pwn_cfg_revision_state,%object
.extern pwn_cfg_write_begin
.extern pwn_cfg_write_commit

.section .text.pwn_cfg_owner_wrappers,"ax",%progbits
.balign 4
.global pwn_cfg_bulk_write
.type pwn_cfg_bulk_write,%function
.thumb_func
pwn_cfg_bulk_write:
 mrs r1,apsr
 push {r0,r1,r2,r3,r4,r5,r6,lr}
 movs r6,#0
 b .Lcommon
.size pwn_cfg_bulk_write,.-pwn_cfg_bulk_write
.global pwn_cfg_defaults_write
.type pwn_cfg_defaults_write,%function
.thumb_func
pwn_cfg_defaults_write:
 mrs r1,apsr
 push {r0,r1,r2,r3,r4,r5,r6,lr}
 movs r6,#4
.Lcommon:
 /* Fixed owners only: bulk proxy or untouched native defaults. */
 mov r0,r12
 push {r0}
 mov r4,sp
 /* The private writer and post-body LR/APSR occupy16 aligned bytes. */
 mov r0,sp
 movs r1,#7
 bics r0,r1
 mov sp,r0
 sub sp,#16
 ldr r0,.Lstate
 mov r1,sp
 bl pwn_cfg_write_begin
 /* Tracking failure cannot suppress either unchanged native operation. */
 adr r5,.Loriginals
 ldr r5,[r5,r6]
 ldr r6,[r4,#28]
 ldr r0,[r4]
 mov r12,r0
 ldr r1,[r4,#8]
 msr apsr_nzcvq,r1
 ldr r0,[r4,#4]
 ldr r2,[r4,#12]
 ldr r3,[r4,#16]
 blx r5
 /* Capture the actual post-body values, not the entry LR or core results. */
 mrs r6,apsr
 str r0,[r4,#4]
 str r1,[r4,#8]
 str r2,[r4,#12]
 str r3,[r4,#16]
 mov r5,r12
 str r5,[r4]
 mov r5,lr
 str r5,[sp,#8]
 str r6,[sp,#12]
 ldr r1,[sp]
 cmp r1,#0
 beq .Lrestore
 ldr r0,.Lstate
 ldr r2,[sp,#4]
 bl pwn_cfg_write_commit
.Lrestore:
 ldr r5,[sp,#8]
 mov lr,r5
 ldr r6,[sp,#12]
 ldr r5,[r4]
 mov r12,r5
 mov sp,r4
 add sp,#4
 msr apsr_nzcvq,r6
 pop {r0,r1,r2,r3,r4,r5,r6}
 pop {pc}
.size pwn_cfg_defaults_write,.-pwn_cfg_defaults_write
.balign 4
.Lstate: .word UNBOUND_pwn_cfg_revision_state
.Loriginals:
 .word pwn_cfg_bulk_original_proxy
 .word 0x83b29f

/* Conditional fixture slots only. Existing scalar veneers occupy83a844..54. */
.section .text.pwn_cfg_bulk_veneer,"ax",%progbits
.balign 4
.global pwn_cfg_bulk_veneer
.type pwn_cfg_bulk_veneer,%function
.thumb_func
pwn_cfg_bulk_veneer:
 ldr r1,1f
 bx r1
1: .word pwn_cfg_bulk_write
.size pwn_cfg_bulk_veneer,.-pwn_cfg_bulk_veneer

.section .text.pwn_cfg_bulk_original_proxy,"ax",%progbits
.balign 2
.global pwn_cfg_bulk_original_proxy
.type pwn_cfg_bulk_original_proxy,%function
.thumb_func
pwn_cfg_bulk_original_proxy:
 push {r4,lr}
 /* B16 from83a85e to the unchanged original body83ae90; link asserts slot. */
 .inst.n 0xe317
.size pwn_cfg_bulk_original_proxy,.-pwn_cfg_bulk_original_proxy
