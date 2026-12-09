ENTRY(original_thumb_entry)
SECTIONS {
 .header 0x826000 : { *(.header) }
 .text 0x826400 : { *(.text) }
}
