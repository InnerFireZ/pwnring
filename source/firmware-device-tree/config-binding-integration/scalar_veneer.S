#ifndef PWNRING_SELECT_STOCK17_SCALAR_CONFIG_ABI
#error Select only with exact scalar12 entry routing
#endif
#if !defined(__arm__) || !defined(__thumb__) || !defined(__ARM_ARCH_6M__)
#error Cortex-M0 Thumb only
#endif
.syntax unified
.cpu cortex-m0plus
.thumb
.section .text.pwn_cfg_scalar12_veneer,"ax",%progbits
.balign 4
.global pwn_cfg_scalar12_veneer
.type pwn_cfg_scalar12_veneer,%function
.thumb_func
pwn_cfg_scalar12_veneer:
 ldr r1,1f
 bx r1
1: .word pwn_cfg_scalar12_write
.size pwn_cfg_scalar12_veneer,.-pwn_cfg_scalar12_veneer
