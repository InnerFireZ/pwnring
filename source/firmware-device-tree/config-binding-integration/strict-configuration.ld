/* Exact stock17 append/retired-feature space; retain every production section. */
ENTRY(pwn_stock17_ram_initialize)
MEMORY {
  RECLAIM_A (rx) : ORIGIN = 0x83864a, LENGTH = 0x74
  RECLAIM_B (rx) : ORIGIN = 0x8386c0, LENGTH = 0x94
  RECLAIM_C (rx) : ORIGIN = 0x845454, LENGTH = 0x22c
  RECLAIM_D (rx) : ORIGIN = 0x845a00, LENGTH = 0x42c
  CALLBACK_E (rx) : ORIGIN = 0x83a7a8, LENGTH = 0x9a
  CALLBACK_F (rx) : ORIGIN = 0x83a844, LENGTH = 0x68
  CALLBACK_G (rx) : ORIGIN = 0x83a8ae, LENGTH = 0x86
  SENDER_H (rx) : ORIGIN = 0x829cee, LENGTH = 0x34
  SENDER_I (rx) : ORIGIN = 0x829d24, LENGTH = 0x28
  SENDER_J (rx) : ORIGIN = 0x829d4e, LENGTH = 0x4c
  SENDER_K (rx) : ORIGIN = 0x829d9c, LENGTH = 0x28
  SENDER_L (rx) : ORIGIN = 0x829dc8, LENGTH = 0x34
  STEP_X (rx) : ORIGIN = 0x83f118, LENGTH = 0x128
  STEP_Y (rx) : ORIGIN = 0x83f254, LENGTH = 0x17c
  CFG_OWNER (rx) : ORIGIN = 0x83eb24, LENGTH = 0xac
  CFG_BEGIN (rx) : ORIGIN = 0x83f06c, LENGTH = 0x74
  CFG_BOOT (rx) : ORIGIN = 0x83e91c, LENGTH = 0x30
  APPEND (rx) : ORIGIN = 0x8471cc, LENGTH = 0x2e34
  PRIVATE (rw) : ORIGIN = 0x20e030, LENGTH = 0xbd0
}
PHDRS { reclaim_a PT_LOAD FLAGS(5); reclaim_b PT_LOAD FLAGS(5); reclaim_c PT_LOAD FLAGS(5); reclaim_d PT_LOAD FLAGS(5); callback_e PT_LOAD FLAGS(5); callback_f PT_LOAD FLAGS(5); callback_g PT_LOAD FLAGS(5); sender_h PT_LOAD FLAGS(5); sender_i PT_LOAD FLAGS(5); sender_j PT_LOAD FLAGS(5); sender_k PT_LOAD FLAGS(5); sender_l PT_LOAD FLAGS(5); step_x PT_LOAD FLAGS(5); step_y PT_LOAD FLAGS(5); cfg_owner PT_LOAD FLAGS(5); cfg_begin PT_LOAD FLAGS(5); cfg_boot PT_LOAD FLAGS(5); flash PT_LOAD FLAGS(5); ram PT_LOAD FLAGS(6); }
SECTIONS {
  .reclaim_a : { *(.text.pwn_placement_submitted) } > RECLAIM_A :reclaim_a
  .reclaim_b : {
    *(.text.orbit_device_execution_indicator) *(.text.runtime_display)
    *(.text.runtime_brightness_on) *(.text.runtime_brightness_off)
  } > RECLAIM_B :reclaim_b
  .reclaim_c : {
    *(.text.orbit_hid_valid) *(.text.orbit_hid_sent) *(.text.orbit_hid_start)
    *(.text.orbit_hid_enter) *(.text.orbit_hid_arm) *(.text.orbit_device_indicator)
  } > RECLAIM_C :reclaim_c
  .reclaim_d : {
    *(.text.orbit_runtime_state) *(.text.orbit_hid_poll)
    *(.text.orbit_keyboard_register) *(.text.orbit_hid_led)
    *(.text.qring_hid_register) *(.text.orbit_upload_command)
    *(.text.orbit_keyboard_send)
  } > RECLAIM_D :reclaim_d
  .callback_e : { *(.text.pwn_placement_prepare) *(.text.pwn_placement_invalidate) } > CALLBACK_E :callback_e
  .cfg_scalar_veneer 0x83a84c : { *(.text.pwn_cfg_scalar12_veneer) } > CALLBACK_F :callback_f
  .cfg_bulk_veneer 0x83a854 : { *(.text.pwn_cfg_bulk_veneer) } > CALLBACK_F :callback_f
  .cfg_bulk_proxy 0x83a85c : { *(.text.pwn_cfg_bulk_original_proxy) } > CALLBACK_F :callback_f
  .cfg_commit 0x83a860 : { *(.text.pwn_cfg_write_commit) *(.text.runtime_irq_lock) *(.text.runtime_irq_unlock) } > CALLBACK_F :callback_f
  .callback_g : { *(.text.pwn_stock17_button_gpio) } > CALLBACK_G :callback_g
  .sender_h : { *(.text.pwn_stock17_button_short) *(.text.pwn_ota_write) } > SENDER_H :sender_h
  .sender_i : { *(.text.pwn_stock17_button_release) } > SENDER_I :sender_i
  .sender_j : { *(.text.pwn_stock17_app_io) } > SENDER_J :sender_j
  .sender_k : { *(.text.runtime_anchor_port) } > SENDER_K :sender_k
  .sender_l : { *(.text.runtime_queue_wakeup_request) } > SENDER_L :sender_l
  .step_x : { *(.text.exit_mode) *(.text.pwn_stock17_menu_next) *(.text.pwn_stock17_menu_restore) *(.text.pwn_placement_request) *(.text.pwn_placement_preempt) *(.text.pwn_cfg_read_begin) } > STEP_X :step_x
  .step_y : { *(.text.pwn_placement_command) *(.text.pwn_placement_poll) *(.text.pwn_placement_normal) *(.text.pwn_cfg_read_valid) } > STEP_Y :step_y
  .cfg_owner : { *(.text.pwn_cfg_owner_wrappers) *(.text.pwn_cfg_boot_init) } > CFG_OWNER :cfg_owner
  .cfg_begin : { *(.text.pwn_cfg_write_begin) } > CFG_BEGIN :cfg_begin
  .cfg_boot : { *(.text.pwn_stock17_ram_initialize) } > CFG_BOOT :cfg_boot
  .text : { *(.text*) } > APPEND :flash
  /* Keep compiler merge-entry metadata well-typed instead of mixing it into
     plain rodata with SHF_MERGE/SHF_STRINGS and sh_entsize=0. */
  .rodata.cst16 : { *(.rodata.cst16) } > APPEND :flash
  .rodata.str1.1 : { *(.rodata.str1.1) } > APPEND :flash
  .rodata : { *(.rodata*) } > APPEND :flash
  .bss.pwn_event_queue 0x20e87c (NOLOAD) : { *(.bss.pwn_event_queue) } > PRIVATE :ram
  .bss.cfg_revision 0x20eb64 (NOLOAD) : { *(.bss.UNBOUND_pwn_cfg_revision_state) } > PRIVATE :ram
  .forbidden (NOLOAD) : { *(.data*) *(.sdata*) *(.bss*) *(COMMON) } > PRIVATE :ram
  .ARM.attributes 0 : { *(.ARM.attributes) } :NONE
  .comment 0 : { *(.comment) } :NONE
  .symtab 0 : { *(.symtab) } :NONE
  .strtab 0 : { *(.strtab) } :NONE
  .shstrtab 0 : { *(.shstrtab) } :NONE
  /DISCARD/ : { *(.note.GNU-stack) }
}
ASSERT(SIZEOF(.forbidden) == 0, "Unreviewed writable storage")
ASSERT(SIZEOF(.bss.pwn_event_queue) == 600, "Wrong queue allocation")
ASSERT(runtime_event_queue_storage == 0x20e87c, "Wrong queue address")
ASSERT(ADDR(.rodata) + SIZEOF(.rodata) <= 0x84a000, "Current-ring flash overflow")

ASSERT(SIZEOF(.bss.cfg_revision)==8,"Wrong configuration state size")
ASSERT(UNBOUND_pwn_cfg_revision_state==0x20eb64,"Wrong configuration state address")
