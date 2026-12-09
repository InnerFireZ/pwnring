# Isolated numeric SHOW frame correction

The candidate SHOW payload now matches the actual existing
`device.c:orbit_device_execution_indicator(color,1)` renderer exactly:

```text
03 color 00 06 4f 4f 07 32 brightness_on brightness_off 00 00 00 00 00 00
```

Only normal color byte1 and brightness bytes8/9 survive into SHOW. Clock auxiliary
digits10/11, native hold/control fields and all other normal-page payload are
cleared/overwritten. RESTORE still copies **all16 bytes of the latest admitted
normal frame**, including its auxiliary/control bytes. The36-byte state,
28-byte work record/frameoffset8, epoch/no-wrap/high-water rules, expiry/priority
behavior, submission status and retry protections are unchanged.

The only application source edit is the SHOW branch in this folder's copy of
`placement.c`; the header is byte-identical to the frozen original. The full
single replacement and source hashes are recorded in `source-change.json`.
Canonical sources/prepare/64e, frozen634/bb6a,16307 and168ef remain untouched.
No native provider or driver was added. No protocol, roots or ABI changed.

| Measurement | Frozen baseline | Isolated variant | Delta |
| --- | ---: | ---: | ---: |
| Pure coordinator flash |634|646|+12B|
| Staged integration vs168ef |14775|14787|+12B|
| Caller-owned coordinator |36|36|0|
| Guarded total bridge tail |44|44|0|

Pure module is646B/313 audited M0 instructions, no writable data or undefined
symbols. Staged candidate SHA-256:
`50acb1ae35a2ae0033e91b36f4381592a5c6fa15664bd2fd4604606b0541ad34`,
at `staged-build/placement-staged-candidate.o`. All179 defined function symbols
(names/bindings/types),27 roots and both staging exports are preserved. The other
three pure exported function bodies are byte-exact. Against the prior14368-byte
raw-capacity reference, the deficit is419B before backend bodies or padding; this
is not a new executable-placement measurement or an installable artifact.

Both genuine UNBOUND ports remain:

- `runtime_placement_model`: authoritative current normal model/generation.
- `runtime_placement_submit`: bounded owned whole-frame submission.

Private usage remains2868/3024,156 free; tail20eb38..20eb64 is44B, runtime
state2108/prefix2124 and queue600 at20e87c unchanged. No new writable ELF section.

Verification passed:

- Unmodified207 pure sanitizer assertions and the same207 compiled-M0 checks.
- All six existing direct/queue/private × default/hot real-runtime sanitizer
  variants, with231 staged placement assertions each; same231 compiled-M0 checks.
- New14425 sanitizer assertions and the same14425 compiled-M0 assertions covering
  577 SHOW/latest-normal-RESTORE pairs against **compiled actual device.c**.
- All179 function names/bindings/types, original public roots and staging exports;
  M0 ISA audit, R4–R11/SP/redzone, fixed state/alignment/RAM and unbound-port guards.
- Original634B coordinator fails the same new whole-frame renderer comparison on
  the first clock payload as expected (`original-regression-control.json`).
- Every frozen input and all195 canonical source hashes match after the run.

Frame inputs are exact saved native formatter outputs for clock selector1/value480
(auxiliary bytes08/28), numeric selector2/value123, and selector10, from the pinned
`model-ownership-review/model-checks.json`. Selector10's pixel bytes are not used
to infer a screen identity. The test crosses3 colors and8×8 brightness pairs for
each template and adds a poisoned header/control/tail case. This checks the
requested call-shaped payload as bytes without claiming a new semantic mapping.

The reference renderer's `runtime_display` is a C test capture, brightness getters
are fixture values, and the staged model/submit backends remain explicitly
modeled only in tests. Compiled-M0 C-library boundaries are declared in the
receipts, including the harness's memory-clear helper. A returned void display
call or accepted submission is never interpreted as physical1337 completion.

Reproduce:

```sh
/usr/bin/python3.13 analysis/r11c-1304-stock/runtime-port/placement-binding/numeric-frame-review/check_variant.py
/usr/bin/python3.13 analysis/r11c-1304-stock/runtime-port/placement-binding/numeric-frame-review/freeze_report.py
```

The adapters redirect source/object/report paths in the frozen checkers, keeping
all test assertions intact. The finalizer binds the inherited report's bridge
source field to its actual168ef compile input and verifies ABI preservation.
Focused checks are reused only while all their source hashes match. Temporary
fixture executables are cleaned; only relocatable candidate objects remain here.

During the first guard check, a preexisting canonical `PLACEMENT.md` documentation
mismatch stopped the run before any legacy build. Root restored its exact pinned
bytes; the same adapter resumed with all195 guards intact. No expected hash or
assertion was relaxed. [checks.json](checks.json) is the coherent final receipt.
Source/build adoption awaits root review. `production_selected=false`,
`physical_completion_claimed=false`, `flash_ready=false`.
