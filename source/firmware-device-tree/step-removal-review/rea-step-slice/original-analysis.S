.syntax unified
.thumb
.section .header,"a",%progbits
.incbin "/home/bako/ring/firmware/original/R11C_1304/RT11C_1.00.17_251215.bin",80,1024
.section .text,"ax",%progbits
.global original_thumb_entry
.type original_thumb_entry,%function
.thumb_func
original_thumb_entry:
.incbin "/home/bako/ring/firmware/original/R11C_1304/RT11C_1.00.17_251215.bin",1104,46724
.global original_step_increment
.type original_step_increment,%function
.thumb_func
original_step_increment:
.incbin "/home/bako/ring/firmware/original/R11C_1304/RT11C_1.00.17_251215.bin",47828,55816
.global original_xyz_processor
.type original_xyz_processor,%function
.thumb_func
original_xyz_processor:
.incbin "/home/bako/ring/firmware/original/R11C_1304/RT11C_1.00.17_251215.bin",103644,280
.global original_step_delta_read
.type original_step_delta_read,%function
.thumb_func
original_step_delta_read:
.incbin "/home/bako/ring/firmware/original/R11C_1304/RT11C_1.00.17_251215.bin",103924,31784
