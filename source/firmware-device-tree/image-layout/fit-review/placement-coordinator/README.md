# Actual coordinator fit: historical and final snapshots

Historical f87ea4fb candidate remains frozen in this directory with its own source
and commands. It has 14045 raw flash bytes, including the 626-byte module. The
unchanged production layout rejects it by 336 bytes. `receipt.json` and
`current-map.txt` preserve that result; it is not the latest input.

The final stale-RESTORE correction adds eight bytes. Exact candidate
`bb6a7589389874eca684e035f79edd439e59fa09d9b218235d66b5083410b256` and matching
source/commands/checks are frozen in `bb6a/`: 14053 raw bytes, 634-byte module,
36-byte caller state, 28-byte work object, zero extra allocated target RAM.

Root reviewed the already-retired ordinary HID callback extension and permitted
only an isolated experiment. `check_extended_fit.py` hardcodes the exact candidate
and approved contract hashes, verifies original bytes/neighbors and the prior
invalid-ID legacy registration requirement, then copies the production linker
script into a diagnostic layout. It adds only these three holes:

| Range, end exclusive | Whole input function sections | Actual selected bytes |
|---|---|---:|
|83a7a8..83a842|placement_prepare, menu_restore, menu_next|150|
|83a844..83a8ac|stock17_name_set|104|
|83a8ae..83a934|stock17_button_gpio|132|

The 392-byte raw allowance selects 386 bytes. Compiler alignment is preserved.
Existing four reclaimed areas and all append/private bounds remain identical.
The exact three retained callback stubs from contract64612004 and the existing
legacy registration255 stub are mandatory diagnostic patch-plan preconditions;
the original callback table and adjacent generic sender remain preserved.

The **actual strict final link succeeds with 44 append bytes free**, before native
adapters or state integration. ELF SHA256:
`16ea84114cc327438cd0f8ef077c6aa428eff9ebf5f0dec19cd369fc8caa6e1e`.
All 31 roots, both staging exports and all global function exports remain. There
is no undefined substitution, additional garbage collection or ICF. Strict
M0/Thumb code/data mapping, nonwritable flash, original range pins, 600-byte queue
at20e87c, load segments and private RAM checks pass. The fixed extra ranges are
supplied to the existing validator only inside a temporary Python context.

Run the isolated check:

```
/usr/bin/python3.13 analysis/r11c-1304-stock/image-layout/fit-review/placement-coordinator/check_extended_fit.py
```

`bb6a/extended-fit.json` records exact sections, commands, approval hash, validation
and mandatory patches. This is a diagnostic ELF/component-fit result. No
serializer or OTA was emitted; canonical linker/validator/planner/serializer and
preferred64e selection are unchanged. Native source adapters, all-writer display
arbitration, current-model restore, bounded output and physical confirmation are
still absent. No activation or release approval follows; `flash_ready=false`.
