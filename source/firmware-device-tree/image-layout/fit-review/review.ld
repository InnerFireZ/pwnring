ENTRY(qring_hid_register)
SECTIONS {
  .text 0x850000 : { *(.text .text.*) }
  .rodata : { *(.rodata .rodata.*) }
  .bss 0x20e87c (NOLOAD) : { *(.bss .bss.*) }
  /DISCARD/ : { *(.ARM.exidx*) *(.ARM.extab*) }
}
