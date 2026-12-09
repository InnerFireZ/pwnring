# Current five-port full-LTO experiment

Full LTO saves **126 compiled bytes /128 bytes of final placed span** on the
current27-unit production source set. No production option or implementation was
changed. Runtime must run full regressions before selecting it.

| Same selected source/ABI/roots | Component flash bytes | Aligned final span |
| --- | ---: | ---: |
|Current -Oz, no LTO|12025|12027|
|Same -Oz plus -flto=full|11899|11899|

The ordinary rebuild exactly reproduces production object SHA256
`3ee3eac0227f2b80092a03fe22efd8b15b0e7ca7746504fe2ecdd2a3b6d515b3`.
The experimental LTO component is
`full-lto/full-lto/component.o`, SHA256
`d255c2a72bda7cdb1e89a5311555bd0690c5e1a9cb66ce0be593bd98ede34d7a`.

Both retain all13 production roots, identical five unresolved port names,
600-byte queue storage and ARMv6-M/Thumb-1 attributes. All source selection guards,
stock CRC/division reuse, -Oz/freestanding/ABI flags and linker GC roots are the
same. Source files and selected headers were frozen before either build and
checked against the production receipt where listed.

LTO inlines/eliminates23 non-root function symbols, listed exactly in
`full-lto/lto-checks.json`. These include leaf port wrappers used as entry points
by existing fixtures. Those fixtures need root-level adaptation or explicit
retention of required exports; retaining more exports changes the size result and
must be remeasured. The no-LTO getter smoke cases pass; getters absent after LTO
were not falsely counted as tested. Full compiled-object/runtime regressions were
not run, and behavior/ABI equivalence is not yet approved.

This still exceeds the nominal11828-byte window by71 bytes, or72 after four-byte
rounding, before remaining source bodies. It improves the fit problem without
solving it. Diagnostic final ELFs use distinct placeholder addresses for the five
unresolved symbols; they are not firmware images or qualified bindings.

Reproduce with `python3 check_full_lto.py` from this directory while the production
receipt/source revision remains the same. Every exact command is recorded in
`full-lto/commands.json`; those commands use the frozen sources under
`full-lto/source/`. Compiler: Debian clang21.1.8; linker: Debian LLD21.1.8 (see the
machine-readable receipt for exact version strings).
