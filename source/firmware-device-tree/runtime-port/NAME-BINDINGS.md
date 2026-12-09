# Current R11C name parameters

`stock17_name.c` binds apply/restore to stock17's synchronous RAM-only GAP
parameter setters. Success means local parameter-store status0, not advertising
start/completion or an on-air acknowledgment. The original source SHA is pinned
by `stock17_name_check.py`; no persistent setter82d7c0/829690 is called.

Apply accepts1..23 printable ASCII characters without outer spaces, retains a
zero-padded40-byte GAP device-name buffer and31-byte ADV buffer, and checks actual
stock83c314/83bf22 status bytes. The ADV contains flags plus complete local name.
Stock scan response remains unchanged: service UUID FE E7 and manufacturer/MAC
fields, no competing shortened/complete local-name AD type8/9. Existing command
failure calls exit_mode and restores the normal name after any partial update;
the runtime host regression covers both successful and failed restore paths.

Restore executes the original current-model constructor82d400. Four call-site
hooks capture the actual MAC-query and all three setter statuses; a four-bit seen
mask refuses success if hooks are missing. After failure, later setter hooks
refuse additional parameter writes. The constructor's24-byte local-name buffer is
copied into the documented40-byte GAP buffer during restore. This avoids reading
the adjacent BootOnce field as device-name padding. Ordinary non-restore calls
forward the original ABI and arguments.

Mandatory exact stock17 BL replacements, independently checked against source:

| Site | Original bytes / target | Replacement |
|---|---|---|
|82d40a|0ef022fd /83be52|pwn_stock17_name_get|
|82d5c4|0ef0a6fe /83c314|pwn_stock17_adv_set|
|82d5d0|0ef0a7fc /83bf22|pwn_stock17_name_set|
|82d626|0ef075fe /83c314|pwn_stock17_adv_set|

The74-byte private context occupies20eadc..20eb26 after the separate8-byte UART
reservation20ead4..20eadc; total private reservation2806/3024, leaving218bytes.
It uses the existing expanded/zeroed arena, no writable ELF section or heap.
Both ports require the actual provider-ready guard. Calls stay in the APP owner
thread; the constructor and parameter setters are synchronous in the modeled
public contract. Controller effects and hardware operation remain unverified.

Focused and FINAL-object fixtures execute compiled ports, original constructor
and setter wrappers, assert actual format/arguments for R11C_1304, prove status
propagation at every native boundary, validate40-byte padding and no scan-response
name, and refuse missing hooks/unready provider. Explicit substitutions are ROM
parameter-store outcomes/MAC, standard copy/clear/strlen/snprintf, and logging.
`flash_ready=false`.
