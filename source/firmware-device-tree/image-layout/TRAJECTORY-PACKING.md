# Fixed disabled-trajectory packing integration

Root approved contract
`d200fdb0741bcfa47594afbfd375c9162b88c9563e25c1bb02086da8dcf8d2aa`
for offline packing only. The production validator hardcodes its three original
range hashes under the unchanged stock17 whole-image SHA. There is no arbitrary
range parameter or installation approval.

| Region | Explicit sections selected from whole dec9 | Used/capacity |
| --- | --- | --- |
|83864a..8386be|exit_mode|114/116B|
|8386c0..838754|execution_indicator, runtime_display, both brightness getters|148/148B|
|845454..845680|hid_valid/sent/start/enter/arm, device_indicator|556/556B|

The actual selected total is818B. The linker consumes these named sections before
its ordinary append wildcard; it does not merely increase a budget. All other
input sections remain retained. Independent read-only load segments and existing
Thumb mapping/CPU/entry/BL/function-boundary/private-RAM/queue checks remain.

Two additional mandatory fixed patches retain `BX LR` at callback838648 and
starter8386be. Their original bytes are70b5 and10b5 respectively. The planner now
contains11sites: seven calls plus BSS length, service capacity and these two stubs.
Assembly copies only actual section bytes inside the three pinned regions, adds
only those bytes to its original-diff allowlist, and preserves unused region bytes
and all contract neighbor guards. Metadata/CRC finalization is unchanged.

`check_trajectory_packing.py` passes a temporary ELF using all three regions,
checks the11patches and neighbor bytes, independently decodes a reclaimed hook
target, and rejects ten literal/mid-instruction/range/flags/alignment/instruction/
stub/unsupported-byte cases. Existing linker9, validator28, planner12 and assembly
four-fixture/33rejection suites pass. The updated historical synthetic prototype
also passes22rejections and its four reused suites. No debug/device work is added.

## Whole actual dec9 diagnostic

Input SHA is
`dec9b89ba59d6283541c2167377a7af7b9de93c33d7cd76a40f22185672435a2`.
The actual strict final-link command uses `--no-undefined`, fatal warnings,
orphan rejection and alignment sorting, with no substitutions, extra GC or ICF.
Its emitted map retains all154flash input sections/12119raw bytes,116global
function exports and both staging exports. The actual map places818B in the
three reclaim regions and11303B in append space,11304B rounded to4bytes. That
leaves524append bytes **before the missing providers and final relocation costs**.

The strict link still fails on `runtime_notify` and `sec_port_apply_pairable`.
No production ELF or package is emitted. This establishes the present object's
allocation, not the size/behavior of a complete future firmware. A later source
object must rerun placement under its own exact hash.

Receipts: `trajectory-packing-checks.json`, `trajectory-dec9-placement.map` and
`trajectory-dec9-link-error.log`. A checker snapshot includes source hashes in
`trajectory-packing-checkpoint.json`. Runtime source changes/physical producer
storage after dec9 are outside this measurement.

`complete_activation_manifest=false`; `install_approved=false`;
`flash_ready=false`.
