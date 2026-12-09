# Isolated revision cold-initialization check

The root-supplied wrapper now has a focused **five-case** checker. It executes
the actual original stock17 routines at826450 and826470 plus the compiled boot,
private-store, IRQ and frozen revision code. The code hook allows only
`826450..826490`, the compiled fixture text and return sentinel. Only memcpy
at3f848 and zero at3f914 are modeled; no ROM body, service, C0, authentication,
overlay-dispatch, loader or device path runs.

| Case | Initial fill / PRIMASK | Private initialization | Revision result |
| --- | --- | --- | --- |
| Expanded BSS, correct queue |a5 /0|READY set|generation1, active/issued0|
| Expanded BSS, correct queue |5a /1|READY set|generation1, active/issued0|
| Missing BSS expansion |a5 /0|Dirty private span refuses|Original dirty8B untouched|
| Missing BSS expansion |allzero /1|READY set|Exact getter refuses; revision stayszero|
| Expanded BSS, queue deliberately20e880 |a5 /0|READY set|Exact getter refuses; revision stayszero|

The last two controls are significant: they explicitly verify that private
initialization succeeds, yet its success alone cannot authorize revision init.
The original-length word or wrong linked queue address makes the **actual
compiled** `runtime_private_store_port` returnNULL. The checker keeps that getter
symbol in the fixture link; it supplies no fake getter or successful-init stub.

Both good cases also call the real core's boot-init again and verify refusal
without changing generation/state. This is a second **core init** check, not a
claim that calling the entire stock BSS-clearing wrapper twice is safe. Each case
then runs actual826470 and verifies the complete private tail/revision survive.
R4–R11,SP, priorPRIMASK, stack redzones, lower global guard and256B heap guard are
checked. Compiled nonstack stores are restricted to PRIVATE_READY and the8-byte
revision state, under PRIMASK1. All RAM is a synthetic privileged fixture.

The standalone unselected boot object has no writable allocated storage and
still leaves `UNBOUND_pwn_cfg_revision_state` undefined. Its remaining expected
external symbols are `pwn_cfg_boot_init`, `pwn_private_initialize` and
`runtime_event_queue_storage`. The wrapper function is**48B versus24B, +24B**.
The test-only storage source defines queue600 and revision8B, linked at20e87c and
20eb64 respectively in the valid fixture. The wrong-queue address is a rejection
control, not a placement option.

Proposed private use becomes2876/3024,148 bytes free. Numeric tail still ends at
20eb64; the additional state would occupy20eb64..20eb6c. Prefix2124/state2108
and queue600 remain unchanged. This address is only a fixture proposal here:
there is no canonical RAM allocation or combined-candidate placement. The frozen
revision object is411e2576…c7b9; no source or object in that component changed.

Run:

```sh
/usr/bin/python3.13 analysis/r11c-1304-stock/config-revision-cold-review/check_cold.py
```

[checks.json](checks.json) records all five cases, modeled copy/zero events,
actual compiled stores, source hashes, ABI/RAM guards and wrapper cost.
`commands.json` records compilation and the temporary fully bound **test-only**
links. Temporary diagnostic ELFs are cleaned; no firmware ELF/image/package or
serializer is produced. The separate fixture data definitions do not bind the
production UNBOUND revision state.

No `integrated_boot_check`, service registration or unrelated native suite is
called. The standalone wrapper/getter/private initialization is exercised only
within this narrow cold path; actual boot/loader ordering, native privilege,
release integration and configuration-writer hooks remain unproved. All195
canonical inputs and the root source files match after the run.
`actual_boot_loader_or_service_proved=false`, `flash_ready=false`.
