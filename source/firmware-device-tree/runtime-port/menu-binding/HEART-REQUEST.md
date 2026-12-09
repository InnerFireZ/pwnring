# Manual heart request refusal — source ready for guarded adoption

`stock17_heart_gate.c` replaces only native69 handler's charging query at82b400.
Exact original bytes `fdf765fc` call828cce. The handler keeps its validated frame
pointer in R0 at this point (R4 saved it at82b3f6). Root's named protocol identity
receipt `../../pulse-removal-review/heart-identity-checks.json` is pinned by the
checker: command69 types1/6 are heart/realtime heart; type3 is the distinct blood
oxygen control. No range/glyph assumption defines this gate.

The fixed C function `pwn_stock17_heart_request_gate(const uint8_t *)` returns1 for
null or types1/6, before any query, timer, marker, driver or shared sensor request.
The original handler follows its existing nonzero refusal branch, producing its
existing ACK status1 for type1 and status2 for type6. It does not fabricate a
measurement/result or success. All other types call original828ccf and return its
original charging predicate. The shared mask API833dca and shared timer remain
unchanged. Other activity modes using shared heart processing are preserved.

Both `PWNRING_SELECT_STOCK17_HEART_REQUEST_ABI` and
`PWNRING_NO_HEART_MEASUREMENT` are required. Selection also requires the existing
exact stock/source/native call-site gates; the flags alone grant no approval.
The source has32 executable bytes,8 cantunwind bytes, zero writable allocation and
zero undefined symbols under current M0 flags. No storage or new dependency.

## Focused checks and integration API

```
/usr/bin/python3.13 analysis/r11c-1304-stock/runtime-port/menu-binding/check_heart_gate.py
```

Passed517 actual native handler cases: all256 type bytes under charging0/1, plus
realtime-heart action bytes0..4. For the508 non-heart cases, original call routing,
ACK packet, query count and global-state hash match unchanged stock. The9 heart
cases match the existing native refusal ACK, preserve request/global state, and
make no timer/driver/query calls. Input R0 at the compiled gate, original request,
callee-saved registers, stack and redzones are checked. Three missing-selector
builds reject. ASan/UBSan host source tests add1025 assertions across null input,
all256 type bytes and four modeled charging statuses; only the one native query
expression is substituted in a temporary host copy.

`check_heart_gate.check_request_gate(run_command, linker, object_paths, temp_dir)`
can test the exact FINAL component: it GC-links only the gate root in a temporary
fixture, then executes the compiled gate and original82b3f0 handler. No undefined
substitution is needed. `check_host(run_command, compiler, temp_dir)` is reusable
separately. The source gate is the compiled code under test; the original charging
predicate returns selected0/1, and existing downstream timer/marker/display/mode/
sensor/checksum/UART boundaries are modeled and recorded, never operated.

The single required packaging patch is82b400 ->BL
`pwn_stock17_heart_request_gate`, with exact expected bytes above. Root/runtime
owners adopt it with the separate26-byte menu helpers and three menu sites; this
standalone receipt still records production_adopted=false. No production files,
firmware image, approval or asset were created by this task. Reclaimed pulse
capacity remains0 bytes.

Unverified: actual hardware/sensor behavior, automatic activity sources outside
this manual request path, final integrated placement and release activation.
`flash_ready=false`.
