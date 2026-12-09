# Current dec9 LTO decision

Production remains dec9b89ba59d6283541c2167377a7af7b9de93c33d7cd76a40f22185672435a2.
The29-unit source-frozen ordinary rebuild reproduces that exact object. Full LTO
explicitly retains all17 production roots plus both staging exports and passes
M0/Thumb1 code/data audits. Queue600/address20e87c and two unresolved ports remain.

| Build | Raw / sorted diagnostic span | Change versus selected |
|---|---:|---:|
|Selected normal-Oz|12119|0|
|Full LTO,17 roots +2 staging exports|12035|-84|
|Full LTO, additionally retain24 lost public ABI exports|12399|+280|

The smaller LTO candidate69cf2fc57e5cc5df310b3b08fa69af66375f2858ec7a388129db7342f88cfc35
inlines/removes25 non-root helpers addressed by existing FINAL tests. The unchanged
FINAL clock gate fails specifically with KeyError runtime_frequency. Explicit
retention preserves those public ABI exports but loses the size benefit and the
same gate then refuses the missing local now_ms helper. No assertion is removed,
no successful native test is inferred from source equivalence, and no major
caller-level fixture rewrite is pursued per root's bounded-task instruction.

The isolated candidates are not selected. Production object/source hashes still
match release-status.json exactly. Existing selected behavior checks are not
repeated for an unchanged artifact. No profile, name, security, queue or feature
source is modified. No LTO/source-level fallback probe was dispatched after the
root requested stopping when ABI retention erased the gain.

Reproduce the ordinary/full comparison with check_current_lto.py. Frozen sources,
compiler/linker commands and results are under current-dec9/. Additional retention
measurement is current-dec9/retained-abi/measurement.json; exact FINAL refusals and
production-coherence check are current-dec9/rejection.json. Temporary diagnostic
executables were deleted; no deployable image or firmware write was made.

Current production still uses12119 raw bytes,291 over11828 before the two missing
providers; its default-order diagnostic span remains12140/312 over. Full LTO would
still be207 over even if separately qualified. flash_ready=false.
