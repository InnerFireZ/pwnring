# Guarded defaults caller-route proof, separate from frozen owners

PASS: **eight paired cases,16 comparison executions**. Only the authorized
four-byte original caller instruction at `8272b0` executes; execution stops at
`8272b4` **before that instruction executes**. No other caller body is decoded
or executed by this proof. Original stock17 SHA256 remains
`2d0f480efde36a17bdd1896020fff2a4f2b3105da72077b1d0b9664a29aaf1c2`.

| Route | Four bytes | Decoded target |
| --- | --- | --- |
| Guarded original `8272b0` | `13f0f5ff` | Native defaults `83b29e` |
| Emulator-only alternative | `58f0abfe` | Real frozen `pwn_cfg_defaults_write` at fixture `88000a` |

The alternative is compiled as one CortexM0+ Thumb BL with
`R_ARM_THM_CALL` relocation10. The linked function symbol is Thumb `88000b`.
**These destination/encoded bytes are fixture-only.** Any future actual link
must resolve and revalidate its own qualified target; no production BL or image
was written here.

The real wrapper invokes the untouched native defaults body, then commits the
real frozen revision core and returns through the BL's `8272b5` return address.
At stop, PC is exactly `8272b4`; all R0–R12/SP/LR/APSR, configuration writes/order,
notification arguments and opaque-helper arguments match the original route.
Actual post-body LR is preserved, not replaced with entry LR: tested outcomes
include `83b2c7` and modeled helper-clobbered `2468ace0`.

## Eight small cases

Four groups cover SP modulo8=0/4 and PRIMASK0/1. Each performs two successive
defaults calls without resetting revision state or reseeding configuration.
Synthetic boot API initialization establishes generation1; calls finish at2
then3. Both stock default-page3 and the existing approved page1 instruction
variant are exercised identically in original/wrapped comparisons. Preserving
and caller-clobbering helper models exercise actual post-body return capture.

Every wrapped operation has one begin and one later commit, after all eight
native stores, notification and three initialization boundaries. The inherited
fixture performs actual compiled stable-read probes at modeled boundaries;
reads remain ineligible while the owner is busy. Frozen failure/overlap suites
are not repeated. Caller-frame/state canaries, original default-body bytes and
existing scalar-veneer span remain unchanged.

```sh
/usr/bin/python3.13 analysis/r11c-1304-stock/scalar-entry-redirect-review/defaults-callsite-review/check_callsite.py
```

The original defaults/core and frozen two-owner machine are reused. All frozen
owner-file and direct source-dependency pins are checked before and after.
No frozen prototype, object, checkpoint or prior receipt is modified.

## Explicit scope limits

RAM/overlay seeds are synthetic. The test deliberately does **not** call native
boot/BSS/loader initialization; `pwn_cfg_boot_init` is only a synthetic test-state
API call. Production state remains UNBOUND. Privilege CONTROL0 belongs only to
the existing emulator fixture and does not establish the real caller context.

The existing declared boundaries `82c7c2`, `83b6d4`, `83b32a`, `83adf4` remain
modeled, including their chosen return/clobber behavior. Their real bodies,
asynchronous effects, stack usage and physical initialization are not proved.
This closes the guarded call's routing mechanics under that frozen model,
not source installation, native context/boot/loader, full activation or hardware.
No firmware patch, packing, map, allocation, OTA or device operation occurred;
`default_callsite_installed=false`, `flash_ready=false`.
