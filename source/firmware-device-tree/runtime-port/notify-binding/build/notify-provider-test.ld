ENTRY(runtime_notify)
SECTIONS { .text 0x880000 : { *(.text*) } .rodata : { *(.rodata*) } .bss.pwn_event_queue 0x20e87c (NOLOAD) : { *(.bss.pwn_event_queue) } /DISCARD/ : { *(.ARM.exidx*) *(.ARM.extab*) } }
