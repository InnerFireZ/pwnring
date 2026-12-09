/* Isolated source-owned application; no package/flash authorization. */
ENTRY(Reset_Handler)
MEMORY {
    HEADER (r) : ORIGIN = 0x826000, LENGTH = 0x400
    APP (rx) : ORIGIN = 0x826400, LENGTH = 0x23c00
    GLOBALS (rwx) : ORIGIN = 0x207c00, LENGTH = 0x2000
    HEAP (rw) : ORIGIN = 0x209c00, LENGTH = 0xc400
    /* SDK startup's58 vector words at its documented RAM vector base. */
    VECTORS (rw) : ORIGIN = 0x200000, LENGTH = 58 * 4
}
SECTIONS {
    .app_header : {
        KEEP(*(.app.flash.header))
        KEEP(*(.app.flash.header.auth))
        KEEP(*(.app.flash.header_ext))
    } > HEADER
    FLASH_START_ADDR : {
        KEEP(*(RESET))
        . = ALIGN(4);
    } > APP
    __flash_start_load_ad__ = LOADADDR(FLASH_START_ADDR);
    __flash_start_exe_ad__ = ADDR(FLASH_START_ADDR);
    .text : {
        *(.text .text.*)
        *(.app.flash.text)
        /* GCC pre_main executes these directly; no CC_ARM overlay copying. */
        *(.app.overlay_a)
        . = ALIGN(4);
    } > APP
    .rodata : {
        *(.rodata .rodata.* .app.flash.rodata)
        /* Preserve trace strings in actual APP flash; IDs use this ELF. */
        *(.TRACE*)
        . = ALIGN(4);
    } > APP
    .ARM.extab : { *(.ARM.extab* .gnu.linkonce.armextab.*) } > APP
    .ARM.exidx : { *(.ARM.exidx* .gnu.linkonce.armexidx.*) } > APP
    RAM_VECTOR_TABLE : {
        __ram_vector_table_start__ = .;
        KEEP(*(VECTOR))
        __ram_vector_table_end__ = .;
    } > VECTORS AT > APP
    __ram_vector_load_ad__ = LOADADDR(RAM_VECTOR_TABLE);
    __ram_vector_table_length__ = SIZEOF(RAM_VECTOR_TABLE);
    RAM_CODE : {
        __ram_dataon_ro_start__ = .;
        *(.app.data_ram.text)
        . = ALIGN(4);
        __ram_dataon_ro_end__ = .;
    } > GLOBALS AT > APP
    RAM_DATA_ON : {
        __ram_dataon_rw_start__ = .;
        *(.data .data.* .ram.dataon.data)
        . = ALIGN(4);
        __ram_dataon_rw_end__ = .;
    } > GLOBALS AT > APP
    __ram_ro_load_ad__ = LOADADDR(RAM_CODE);
    __ram_dataon_ro_length__ = __ram_dataon_ro_end__ - __ram_dataon_ro_start__;
    __ram_rw_load_ad__ = LOADADDR(RAM_DATA_ON);
    __ram_dataon_rw_length__ = __ram_dataon_rw_end__ - __ram_dataon_rw_start__;
    BSS (NOLOAD) : {
        . = ALIGN(4);
        __ram_dataon_zi_start__ = .;
        KEEP(*(.bss.pwn_event_queue))
        *(.bss .bss.* .ram.dataon.bss*)
        *(COMMON)
        . = ALIGN(4);
        __ram_dataon_zi_end__ = .;
    } > GLOBALS
    __ram_dataon_zi_length__ = SIZEOF(BSS);
    .heap (NOLOAD) : {
        __heap_start__ = .;
        end = .; _end = .; __end = .;
        KEEP(*(.heap))
        __heap_end__ = .;
    } > HEAP
    __HeapLimit = ORIGIN(HEAP) + LENGTH(HEAP);
    /* Cache remains disabled: an unexpected input is a link failure. */
    .cache_disabled (NOLOAD) : { *(.ram.sharecacheram.*) } > GLOBALS
    __cache_dataon_start__ = ADDR(.cache_disabled);
    __cache_data_load_ad__ = LOADADDR(.cache_disabled);
    __cache_dataon_length__ = SIZEOF(.cache_disabled);
    .ARM.attributes 0 : { *(.ARM.attributes) }
    /* SDK ADC object: nonalloc4B ARM toolchain metadata, not target memory. */
    .arm_vfe_header 0 : { *(.arm_vfe_header) }
    .symtab 0 : { *(.symtab) }
    .strtab 0 : { *(.strtab) }
    .shstrtab 0 : { *(.shstrtab) }
    /DISCARD/ : {
        *(.comment) *(.note.GNU-stack) *(.llvm_addrsig)
        /* Nonalloc debugger metadata only; keep runtime ARM.exidx/extab. */
        *(.debug_*) *(.zdebug_*) *(.stab*) *(.gdb_index)
    }
    ASSERT(SIZEOF(.app_header) <= 0x400, "vendor header exceeds occupied1024B span")
    ASSERT(ADDR(FLASH_START_ADDR) == 0x826400, "reset entry moved")
    ASSERT(SIZEOF(RAM_VECTOR_TABLE) == 58 * 4, "unexpected SDK vector count")
    ASSERT(SIZEOF(.cache_disabled) == 0, "shared cache not qualified")
    ASSERT(SIZEOF(.heap) == 0, "separate .heap allocation conflicts with owned OS heap")
}

ASSERT(ORIGIN(GLOBALS) + LENGTH(GLOBALS) == ORIGIN(HEAP), "globals/heap boundary mismatch")
ASSERT(ORIGIN(HEAP) + LENGTH(HEAP) == 0x216000, "combined RAM extent changed")
ASSERT(__ram_dataon_zi_end__ <= ORIGIN(HEAP), "actual globals overlap shared heap")
