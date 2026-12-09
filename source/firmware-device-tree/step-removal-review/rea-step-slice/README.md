# Original-byte Thumb analysis and coefficient helper

This directory contains an analysis ELF, not custom firmware or an OTA package.
`make_analysis_elf.py` copies the pinned original stock17 application header and
payload unchanged into ELF sections at826000/826400. It adds a Thumb entry and
three function labels for Ghidra. Section-byte and symbol assertions pass; the
original BIN remains unchanged. No RAM or low ROM is supplied to Ghidra.

The isolated REA6.10.1/Ghidra12.2 session opened
`original-analysis.elf`, SHA256
`a24c6f153067ff006af4781bd37ae2a283d60cbe186d39de39547b0dd8ebdaef`.
`readback.json` confirms its32-byte83f48c prefix matches the original. The owned
session is closed; no original/database annotations or device operation occurred.
Pseudocode is retained as analysis evidence in the three decompile JSON files.
It is a hypothesis about instructions, with incomplete arithmetic prototypes and
multi-register results requiring particular care. Address83e918 was not an
auto-created Ghidra function; this is an analysis limitation, not code absence.

`check_coefficient_scale.py` instead verifies that helper using actual original
instructions, including getter83f594 and unsigned division83d592. Thirteen signed
magnitude/boundary cases pass with synthetic RAM, preserved saved registers/SP
and stack guards. All executed writes are restricted to the scratch stack; the
only application-state read is word20dc28. No modeled arithmetic, native ROM or
peripheral body executes in this focused test.

The source helper83e918..83e93e reads abs(20dc28), returns125 above3750 and85 below
2550, otherwise returns unsigned floor(abs(20dc28)*100/3000). Its literals are
at83e940/44/48. This establishes the local arithmetic/read dependency; the separate
calculation retirement still needs retained-state, return and range closure.
No overwrite capacity or production implementation is approved here.

Run using the installed interpreter:

```
/usr/bin/python3.13 analysis/r11c-1304-stock/step-removal-review/rea-step-slice/make_analysis_elf.py
/usr/bin/python3.13 analysis/r11c-1304-stock/step-removal-review/rea-step-slice/check_coefficient_scale.py
```

No custom firmware image or device write. `flash_ready=false`.
