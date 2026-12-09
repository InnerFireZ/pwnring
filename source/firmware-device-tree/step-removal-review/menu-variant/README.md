# Isolated step-menu variant

This source extends the already selected heart-menu helper behavior to skip page2
as well as page3. It is an isolated source/object proposal: **not selected**, not a
firmware image, and not proof of full step-calculation removal.

`pwn_stock17_menu_next` retains ADDS/uxtb, then maps result2 or3 to5. The unchanged
native caller still storesR0 and normalizes its original pages4/6. The visible
cycle becomes1→5→1. `pwn_stock17_menu_restore` reads saved page atR5+5, maps saved2
or3 to5, stores only that changed saved byte, and returns with the original
caller-required final `CMP R0,#0` flags. All other menu behavior remains the
original native caller's behavior.

| Function | Previous helper | Variant | Difference |
| --- | ---: | ---: | ---: |
| next |12B|16B|+4B|
| restore |14B|18B|+4B|
| Total code |26B|34B|+8B|

Object: `build/stock17-step-menu.o`, SHA-256
`40fa82e52c8581e68e0122fcabb17d899461c557d20619a91b4544b5d94d962f`.
Additional unwind records are16B, as in the two-function baseline; no writable
allocated data, newRAM, undefined symbols, executable relocations, or extra
compiler helper. Every instruction is2-byte Thumb1 for Cortex-M0+.

The source requires **all three** selectors:

- `PWNRING_SELECT_STOCK17_MENU_ABI`
- `PWNRING_NO_HEART_MENU`
- `PWNRING_NO_STEP_MENU`

The same exported symbol names and original native hook sites are retained:
increment at83b224 and restore at83b24e. There is no new cold-default patch here;
the prior isolated/canonical menu plan already uses page1. Any later isolated
candidate must replace its26B menu input with this34B source, preserving all other
selected inputs and guards. No canonical build wiring was changed.

Verification uses the existing byte-pinned actual native `Menu` harness from
`pulse-removal-review/menu-check.py`, and the compiled-byte/Thumb/no-data/no-undef
checks from `runtime-port/menu-binding/check_menu.py`. Their files are unchanged.
The variant changes only the three explicitly saved comparison expectations:
tap inputs1/2 map to5, restore saved2/3 map to5, and the new1→5→1 cycle.

- All256 current tap values compare against the actual original caller.
- All3×256 saved values compare in native restore contexts current1/3/12.
- Twenty original bypass cases cover current0/6, including saved2/3/12.
- Together1044 original/candidate native comparisons pass, preserving48B observed
  state, publication arguments, callee-saved registers,SP and stack redzones.
- Another512 direct compiled-helper ABI cases verify upper-input-bit truncation,
  untouchedR1–R11/SP, only the intended saved-byte write, and all256 restored
  `CMP0` NZCV results. Explicit current12 tap/saved12 restore checks pass.
- All seven incomplete selector combinations fail compilation; all three
  selectors compile to the exact pinned16B/18B instruction sequences.
- All195 canonical source hashes and the canonical26B menu source remain exact.

Native fixture substitutions remain explicit: ordinary readiness/mode queries
return0; uptime is123456; menu publication records its arguments. No actual
peripheral, timer, event queue, low-level ROM body or device is invoked by this
menu proof. Existing named heart-page identity checks are reused unchanged.

Run:

```sh
/usr/bin/python3.13 analysis/r11c-1304-stock/step-removal-review/menu-variant/check_menu_variant.py
```

[checks.json](checks.json) records exact source/object/fixture hashes, compiled
bytes, native comparisons, directABI checks and all missing-selector rejects.
`commands.json` records compilation. This step does not change the676B calculation
proposal, select any reclaim range, invoke a packer, prove complete step removal,
or approve production. Actual layout must be measured by the reviewed planner;
34B source cost alone is not a fit claim. `flash_ready=false`.
