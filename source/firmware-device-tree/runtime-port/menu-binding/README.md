# Fixed stock17 heart-menu helpers — ready for guarded adoption

`stock17_menu.c` provides only the two exact menu call-site helpers reviewed in
`../../pulse-removal-review/menu-map.md`. There is no arbitrary page configuration
API and no RAM allocation. Selection requires both
`PWNRING_SELECT_STOCK17_MENU_ABI` and `PWNRING_NO_HEART_MENU`, together with the
existing exact original/source/patch-site gates. The macros alone are not release
qualification. Root has qualified the exact named heart-source association in
`../../pulse-removal-review/heart-identity-checks.json` (receipt SHA256
`fb33cef9fda4e29817d35f70d8ae2d2eb795579e35dfe82f7948b104813c552f`).
The checker pins that receipt, its source, preserved APK and named request source.
Heart-page identity is true; actual production adoption remains false here.

The frozen menu fixture's static claim that consumer838a58 ignores cause0f is
incorrect; it substitutes the publisher and does not test that consumer. Current
actual execution proves cause0f reaches formatter8387d8; cause0e is ignored. See
`../../step-removal-review/identity-native-checks.json` and
`../../display-transport-port/caller-context-review/caller-checks.json`. The menu
helper comparisons below remain limited to their stated caller/flag behavior.
No source-hash-pinned fixture or receipt is silently rewritten by this correction.

## Exact register ABI

- `pwn_stock17_menu_next`:12-byte naked Thumb-1 leaf. Replace only83b224's
  `401cc0b2` increment/uxtb with BL. Input is original R0 page; output is
  `(old+1)&255`, except resulting3 becomes5. Only R0/flags change. Existing
  caller stores and4/6/page12 special handling remain intact.
- `pwn_stock17_menu_restore`:14-byte naked Thumb-1 leaf. Replace only83b24e's
  `68790028` saved-load/compare0 with BL. R5 must be the original20dbb4 base;
  load byte[R5+5], normalize3 to5 and store it only in that case, then return
  R0 and NZCV from **CMP R0,#0**. The original caller's following BEQ consumes
  those flags. All other registers and SP stay unchanged.

These are instruction-level call-site ABIs, not ordinary C entry points. The C
signatures expose linkable symbols; C callers must not infer R5/condition flags
from those prototypes. Both helpers return through LR; the original83b1a8 caller
has already saved its own LR. No native SDK, runtime or OS calls are added.
The related cold default83b2a6 `0321 ->0121` remains a separately reviewed packing
patch; it is not installed by this source.

## Focused check

```
/usr/bin/python3.13 analysis/r11c-1304-stock/runtime-port/menu-binding/check_menu.py
```

The checker compiles the real source for Cortex-M0+, validates ELF/attributes,
checks exact12/14-byte functions and decoded Thumb-1 instructions, and feeds the
**extracted compiled bytes** into the pinned native menu fixture. All1044 original
versus proposal comparisons pass, plus cycle/stale-page/page12/register/SP/redzone
checks. Builds missing either selector reject (3 cases). The object has26 executable
bytes,16 cantunwind bytes, zero writable allocation, zero undefined symbols and no
executable relocations. Production already discards qualified cantunwind entries;
final layout/roots must still be checked after adoption.

`check_menu.check_compiled(object_path)` is reusable by the runtime owner for a
standalone compiled helper object. It exercises actual caller83b1a8 against the
compiled code while explicitly modeling eligibility/mode queries, uptime and the
shared event publication boundary. It does not run sensors or change production
files. `menu-source-checks.json` pins source, checker, native fixture and object.

Unverified: measurement removal outside the menu, final ELF placement and physical
behavior. Named source/menu/getter identity is qualified without any sensor
accuracy or hardware claim. No production adoption, firmware image, approval
or asset; `flash_ready=false`.
