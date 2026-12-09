# Exact-object fit accounting — current R11C

Reproduce with `/usr/bin/python3.13 analysis/r11c-1304-stock/runtime-port/check_fit_accounting.py`.
The script independently pins the object hash, two missing symbols,12119 flash
bytes and11852 executable bytes. Generated receipt totals are cross-checks, not
substitutes for those fixed expectations. Original stock17 SHA remains2d0f480e…;
no original package, device or image is changed by this accounting.

Current object SHA256:
`dec9b89ba59d6283541c2167377a7af7b9de93c33d7cd76a40f22185672435a2`.
It contains11852 executable bytes +267 read-only bytes =12119 flash bytes. The sole
writable ELF allocation is600 bytes of NOBITS queue, consuming RAM without a flash
initializer. Allocated unwind tables are absent. Symbol/string tables, attributes
and relocation metadata are nonallocated and excluded from flash usage.

The exact stock reference ends8471cc. The current-target OTA length check and
reviewed stage bounds establish ceiling84a000 /11828 append bytes. The source-only
sum already exceeds that window by291bytes, before the remaining two bodies.

A temporary LLD link with the existing input section ordering adds21 alignment
bytes:12140-byte span, ending84a138,312bytes beyond84a000. It has no range thunks.
Two unbound names are assigned the same synthetic849ffd solely for this layout
measurement; this supplies zero implementation bytes. The temporary ELF is
deleted. The fit receipt pins the linker and records relocation/reference counts.
This diagnostic is not an executable candidate or deployment proof.

Unresolved ports are runtime_notify and sec_port_apply_pairable.
Already implemented boot/private-provider, APP consumer, timer/frequency, GATT,
name and guarded native CRC/division and public OS-ms bodies ARE included in12119bytes. Extra
source-instance/physical-start adapters, placement protocol/display lease and
completion/restoration behavior, missing ports, final alignment/veneers and stack/
IRQ headroom still need their actual implementation/measurement. There is no
evidence-backed numeric minimum for all outstanding work, so those receipt
budgets stay null. No validation/owner/epoch/NoDisplay checks were removed.

Private RAM is2124 prefix/state +600queue +8 UART reservation +74name =2806/3024,
leaving218bytes in20e030..20ec00. The compiled provider checks the expanded BSS
length, queue placement and initialized cookie; actual cold init/stock overlays
are covered offline. Hardware ownership, stack headroom and callback liveness
remain unverified.

HOT-LAYOUT.md records384 bytes recovered through target-only RAM field placement;
all9 sanitizer suites and every FINAL regression pass, with state/anchor/queue
placement and portable default behavior preserved. SHARED-CLEAR.md adds28bytes
through byte-clear reuse, with8436 extra ASan/UBSan bounds/alignment cases; normal
-Oz remains selected. SERVICES-INSTALL.md then adds the24-byte cold-boot wrapper
(+1 retained root), for17 current roots with both staging exports preserved.
Six standalone and six FINAL service-order/private-state cases pass along with
the complete existing gates.

An older frozen5-port object3ee3eac0… had12025 raw bytes. Read-only link sorting
saved13 padding bytes; full-LTO trials saved further code but were not selected
or fully regressed, and do not include this name provider. Their savings cannot
be subtracted from the new object without rebuilding/proving the new selection.

Complete fit is not proved. `flash_ready=false`.

UPTIME-BINDINGS.md closes the clock source using exact new current-unit CLOCK
captures. The direct-ms target saves74bytes versus generic1000Hz conversion;
this includes closing runtime_ticks and yields net60bytes below1ee39f55. All
existing gates plus70000 clock-unit cases and actual FINAL API/absolute-ms checks
pass. No pre-scheduler time read, extra RAM, LTO or reduced validation is selected.
