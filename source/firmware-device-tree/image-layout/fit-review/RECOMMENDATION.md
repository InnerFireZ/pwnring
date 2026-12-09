# Link-only fit recommendation

Add **`--sort-section=alignment` to the final ELF link**, keeping every existing
root and declared section alignment. On the receipt-matching production snapshot
SHA256 `3ee3eac0227f2b80092a03fe22efd8b15b0e7ca7746504fe2ecdd2a3b6d515b3`,
this reduces final padding from15 to2 bytes: **13 bytes saved**, or12 after rounding
the payload to four bytes. It does not reduce the12025 bytes of compiled input.

| Diagnostic final link | Flash span | Padding | Saving |
| --- | ---: | ---: | ---: |
|Existing roots/GC|12040|15|0|
|Add alignment sorting|12027|2|13|
|Add safe ICF alone|12040|15|0|
|Alignment sorting plus safe ICF|12027|2|13|

The production object already uses function/data sections and section garbage
collection. Repeating proper GC at the final link removes **zero further bytes**
with all13 existing roots preserved. No exactly duplicate allocated sections with
identical contents and relocations were found. Safe ICF saves0 on this partial
object; LLD conservatively rejects its `SHT_LLVM_ADDRSIG` with `sh_link=0` from
`ld -r`. Do not enable unsafe folding or weaken alignment to chase this budget.

Verification: all145 flash input sections retain their size, alignment and exact
bytes except normal link relocation fields; all134 function symbols and13 roots
remain. The600-byte queue remains at20e87c. Six benign literal-getter cases pass
per link variant,24 total, without executing ROM, lifecycle or authentication code.
Full runtime behavior was not rerun because production inputs were unchanged.

The aligned span still exceeds the nominal11828-byte window by199 bytes (200 when
four-byte rounded), before the five remaining source bindings. This optimization
cannot establish fit. Padding must be budgeted in addition to the current section
sum, and final placement/regression checks still apply.

Reproduce: `/usr/bin/python3.13 analysis/r11c-1304-stock/image-layout/fit-review/check_link_fit.py`.
Evidence: `snapshot.json`, `fit-checks.json`, `baseline.map`, `aligned.map` and
`review.ld`. The generated ELFs use distinct placeholder addresses for five
unresolved symbols solely to compare layout. They are not firmware images or
qualified source bindings. Runtime/source files were not modified.
