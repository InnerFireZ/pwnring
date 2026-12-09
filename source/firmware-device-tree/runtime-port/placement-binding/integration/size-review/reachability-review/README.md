# Required-entry relocation reachability: zero dead-function bytes

The exact tested168ef candidate has **no function-section deletion candidate**
under ordinary relocation reachability. All179 nonzero function symbols and
all12 allocated non-executable sections are reachable from the required27 roots
plus both staging entries. No additional callback/data roots are needed to obtain
that result; conservatively retaining them cannot reveal more dead functions.

Subject:
`../remove_redundant_getter/build/placement-staged-candidate.o`
SHA-256 `168ef091815255d3b28852a0164c2871ef51b621633127465a63c35ce2772f0d`.
This remains the14775-byte raw staged object, with the same two UNBOUND display
ports,44-byte placement tail, and407-byte nominal raw deficit before backend
bodies or placement padding. Canonical64e remains untouched.

The read-only checker fixes the29 entry names in its source, verifies the exact
whole-object hash before and after inspection, and builds section edges from
every ordinary ELF relocation to a defined symbol/section. The object contains
431 `R_ARM_THM_CALL` and28 `R_ARM_ABS32` relocations. It follows code calls and
address/table references alike; it never filters callback tables or globals.
Undefined targets remain `runtime_placement_model` and
`runtime_placement_submit` and are not replaced.

The largest three function-section witnesses illustrate why size alone does not
make these implementations candidates:

| Function | Symbol bytes | Entry-root relocation path |
| --- | ---: | --- |
| qring_runtime_dispatch |2400|qring_runtime_dispatch_queued → qring_runtime_dispatch|
| sec_gap |450|qring_runtime_dispatch_queued → qring_runtime_dispatch → sec_gap|
| orbit_hid_valid |352|qring_runtime_dispatch_queued → qring_runtime_dispatch → orbit_upload_command → orbit_hid_load → orbit_hid_valid|

These are metadata paths, not analysis or execution of those function bodies.
Since the set of unreferenced function sections is empty, no source helper was
selected for caller/body analysis; the maximum-three-candidate budget was not
spent on unrelated functions. This closes the proposed hypothesis at0 bytes.

Reachability is conservative section-level evidence. It does not prove every
instruction is executed, nor justify removing exports, parsing control-flow to
delete portions, or changing the required all-global retention policy. No such
transformation was attempted. No linker, GC, LTO, ICF, stripping, compilation,
native execution, ROM/device action, or canonical source/manifest edit occurred.
Existing runtime regressions were not repeated for a metadata-only review.

Reproduce:

```sh
/usr/bin/python3.13 analysis/r11c-1304-stock/runtime-port/placement-binding/integration/size-review/reachability-review/check_reachability.py
```

[reachability.json](reachability.json) contains every edge, every function's
shortest retained-entry witness, the12 data-section results, and source hash of
the checker. `reclaimable_bytes=0`, `flash_ready=false`.
