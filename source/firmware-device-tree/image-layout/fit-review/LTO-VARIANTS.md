# Four bounded LLVM size variants

The best raw result is **11871 bytes**,28 bytes below the11899-byte full-LTO
baseline. It uses **`--mllvm=-inline-threshold=0` at the LTO partial-link step**,
with the same27 frozen -Oz bitcode units and unchanged source guards/ABI/root list.
It remains43 bytes over the11828-byte window (44 after four-byte rounding), before
pending providers. No source, feature, alignment or production selection changed.

| LTO link variation | Placed bytes | Extra saving vs11899 |
| --- | ---: | ---: |
|`--mllvm=-enable-machine-outliner=always`|11899|0|
|`--mllvm=-inline-threshold=0`|11871|28|
|`--lto-O1`|12011|-112|
|`--lto-O3`|11899|0|

All variants retain all13 production roots, the same five undefined ports,
600-byte queue at20e87c and ARMv6-M/Thumb-1 attributes. Generated instructions were
audited with the existing M0 instruction restrictions; best candidate has5204
audited instructions. Outlining emits no outlined functions on this snapshot.

**The28-byte result is not a drop-in validated selection.** It inlines/eliminates
`pwnring_stage_level` and `query_level` while restoring two other non-root symbols.
The existing production assertion requiring the staging export therefore fails.
Its source guard definitions are unchanged, but preservation of the guard's
compiled behavior needs full regressions. Retaining that export changes the size
and would require a separate measurement; no fifth variant was attempted. Do not
weaken a guard/assertion simply to accept this result. The other three variants
offer no additional size saving.

Exact bitcode hashes, symbols, root addresses, flags, maps and commands are in
`lto-variants/variant-checks.json` and `lto-variants/commands.json`. The candidate
component is `lto-variants/inline-threshold-0/component.o`. Reproduce the bounded
pass with `python3 check_lto_variants.py` using the frozen full-LTO snapshot.
Full behavior/ABI regressions were not run. Diagnostic final ELFs still contain
placeholder addresses for unresolved functions; no firmware image was created.
