# Shared byte-clear reuse

Only the reviewed four-file change is selected: generic __aeabi_memclr aliases
the existing volatile byte-wise __aeabi_memclr4 body, then runtime state, keyboard
state and31-byte advertisement clears reuse that single implementation. The
generic entry permits unaligned pointers; neither name nor ABI implies a new
alignment requirement because the unchanged implementation accesses bytes.
No portable behavior, validation, state layout, profile capacity or failure path
changes. The native divide selection stays separate; host helper tests exclude
the unselected legacy divide imports through ORBIT_LIBC_TEST.

The normal-Oz isolated rebuild exactly matches independently reviewed object
f31fd26f287a46fb3880c325a5d6a38df57924e3b80bfcf9cad16d07f1f52437:
12155 raw flash bytes,11888 code+267 read-only, saving28 against e72c4245's12183.
All16 production roots, both staging exports,3 unresolved ports and600-byte queue
are retained. shared-clear/measurement.json records exact inputs/commands before
full regression qualification. No LTO is selected.

memclear_test.c checks every size0..2108 and alignment0..3 with unchanged-buffer
guards (8436 cases) under ASan/UBSan against the actual selected helper source.
The existing9 sanitizer fixtures and every FINAL compiled ABI/name/boot/CRC/
transport/security/queue suite are required as well. FINAL native initialization
and name cases execute the actual shared helper. release-status.json records
qualification and source hashes; this file does not independently claim a pass.
Private RAM remains2806/3024, including the8-byte UART reservation and74-byte
name context. Three missing provider contracts and total fit remain unresolved.
No live calls or blocked tracing; flash_ready=false.
