# R11C runtime preparation

This directory contains source and Cortex-M0+ relocatable components, not a full
firmware/OTA image. Preferred artifact and hashes are production_preparation in
release-status.json, which records exact current flash bytes and remaining room.
APP-LINK.md closes APP getters/CONNECT ordering and disconnect request; GATT-SEND.md
closes copied send and retained registration. BOOT-BINDINGS.md binds the cold
provider; guarded timer, APP wake, name and UPTIME-BINDINGS.md sources leave2 ports. STOCK-REUSE.md replaces
duplicate divide and CRC code without dropping validation or the divide zero
guard. Private prefix/state2124
plus queue600, UART reservation8 and name context74 needs2806/3024 bytes,
leaving218. Full fit is not demonstrated.

Features in the real core:512 RAM instructions/no autoexecute, fresh physical
start and repeat after DONE,1337 while HID runs with finish/cancel/error clearing,
NoDisplay flags1/IO3 pairing, physical identity/generation owner claim, serialized
copied command/GAP/physical/CCCD events, source-epoch rejection, independent stock
UART/OTA fallback when keyboard memory/registration fails. Motion/pulse extensions
and numeric passkey fields/callbacks are absent. Existing owner text/button-mode
commands remain because current Android RingService still uses them.

Run `/usr/bin/python3.13 analysis/r11c-1304-stock/runtime-port/prepare.py`.
Six address/undefined-sanitizer fixtures pass. The FINAL preferred object itself
reruns45 stock/nonradio,67 security,12 transport,28 plumbing,2532 inputs on each
of two divide entrypoints,4 brightness pairs/6 timer-helper paths, and2 integrated
boot RAM patterns. All controller/ROM/peripheral substitutions are explicit in
the receipt. Rejected optimizer probes are not selected.

Contracts and limits: BINDINGS.md (baseline33-port comparison),
STOCK17-BINDINGS.md (four original-entry comparison), SECURITY-BINDINGS.md,
TRANSPORT-BINDINGS.md, PLUMBING.md, CLOCK-TIMER.md, QUEUE.md. Current exact missing
facts are PREPARATION-GATES.md. PLACEMENT.md records future phone-placement1337 /
lift restoration; no display-sync opcode/coordinator was invented.

Production excludes unused review candidate adapters. Remaining ports are notify
and pairability completion. Native origin/physical timestamp producers,
timer/GATT/controller behavior, ROM compatibility, physical display/charge/CPU
bounds remain unverified. Actual provider/boot/APP/name hooks are implemented with
mandatory package patches; name success is synchronous local parameter storage.
No original file, phone or radio was changed. hardware_activated=false, flash_ready=false.
