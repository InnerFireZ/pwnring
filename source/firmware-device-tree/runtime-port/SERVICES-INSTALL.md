# Cold-boot HID registration installation

Selected pwn_stock17_services_initialize calls original stock17 native82d7f4 FIRST,
then qring_hid_register(0), then restores the exact original R0 return. The callback
argument is unused by the private registration function. Callee-saved registers,
SP and caller continuations are preserved. The24-byte wrapper adds no new state.

Mandatory caller-only hook:8269ac, original bytes06f022ff /BL82d7f4, replacement
pwn_stock17_services_initialize. The entire original native routine, ordinary
registration order/IDs and general callback remain intact. Existing capacity
patch82d7f6 MOVS R0,#5 (0520)→#6 (0620) remains mandatory. No UART callback body,
lifecycle source, authentication path or new ROM/device read is involved.

Actual caller continues8269b0→826946,8269b4→826970,8269b8→scheduler131c2 after
registration. This is the original cold-boot phase before scheduler start. Saved
GATT evidence accepts appending a service before native readiness; subsequent
asynchronous activation remains a separate gate. UPTIME-BINDINGS.md qualifies the
public OS-ms source. Registration does not read uptime before scheduler start; its FINAL
fixture explicitly forbids entering the bound clock port during cold boot.
Local cached-setter status0 remains an explicit substitute.

Six standalone and six FINAL-object cases execute actual82d7f4 instructions with
existing native service/helper bodies modeled. They verify all10 ordinary native
calls before the private entry, original service IDs/callback arguments, native
R0 preservation through private success/failure, unready/foreign private refusal,
no second private append or mutation after accepted/rejected registration, and
the actual patched caller plus all three original continuations. FINAL cases run
the selected private provider, allocator, state clear, cached configuration and
ordinary keyboard attribute construction; only GATT resource acceptance, cached
setter results are modeled as labeled in the receipt.

This hook runs once at cold boot. Repeating the whole native service initializer
is unsupported and is not made idempotent by this wrapper; private registration's
existing once-only guard must not be confused with reinitializing the stock stack.
The ordinary source paths were not altered to bypass that guard.

Baseline f31fd26f…12155 raw bytes becomes1ee39f55…12179 (+24), with17 retained
roots, both staging exports and unchanged3 unresolved ports. State2108, prefix/
state2124, queue600 at20e87c and total private reservation2806/3024 do not move.
services-integration/measurement.json records the focused measurement and proof;
release-status.json records required full FINAL/sanitizer qualification. No image,
live operation, async activation or hardware validation is claimed; flash_ready=false.
