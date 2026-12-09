# Present-map relocation feasibility

All459 allocated-input relocations were checked against the **existing saved
failure map**, using each relocation's exact symbol-table section and symbol
index, then its defining section's mapped base plus symbol-relative value.
No new link, packer, firmware/peripheral/ROM execution or body analysis occurred.

| Relocation | Uses | Encoded implicit addend | Present-map result |
| --- | ---: | --- | --- |
|R_ARM_THM_CALL|431|All−4|429 defined direct Thumb calls feasible;2 genuinely undefined|
|R_ARM_ABS32|28|All0|All28 mapped32-bit words resolvable|

No unsupported relocation type/format or SHN_ABS import occurs among these459
uses. The checker still distinguishes SHN_ABS from section-relative definitions;
it does not add a map base to an absolute symbol. All457 defined uses are mapped
section definitions. Two same-named local functions `submit` exist, so name-based
symbol lookup is deliberately not used for resolution. Every result records the
symbol index, source/target section indices, value and exact placement.

For every branch, the checker verifies a4-byte BL in a Thumb-code mapping interval
and decodes the signed S/J1/J2 immediate rather than assuming the addend. With
`S` the mapped symbol address without its Thumb marker and `T` that marker, it
uses the ABI expression `((S+A)|T)-P`. All currently defined call targets are
Thumb functions in mapped executable code. Their current addend−4 accounts for
the instruction's architecturalPC+4.
[Arm ELF ABI2025Q1, relocation actions and Thumb relocations](https://github.com/ARM-software/abi-aa/blob/2025Q1/aaelf32/aaelf32.rst).

All429 resolved displacements fit **even the conservative±4MiB range** of the
existing selected `stock17_name_check.bl` encoder. Each predicted encoding is
round-tripped through immediate decoding and the existing M0/Thumb disassembler
to its exact architectural target. Nothing is patched into the object/image.
The minimum displacement is−129670B, maximum+130422B; largest absolute130422B.
No resolved branch needs an ARM-state interworking operation or a range veneer
under this test. Additional veneer bytes indicated for these resolved uses:0.
This does not rely on a larger J1/J2 extension range. The implicit-addend decoding
corresponds to the matching LLVM21.1.8 implementation.
[LLD ARM relocation implementation](https://github.com/llvm/llvm-project/blob/llvmorg-21.1.8/lld/ELF/Arch/ARM.cpp).

ABS32 sites are aligned words in a data mapping interval or non-executable data
section. The complete word is read as the implicit32-bit addend; the computed
pointer/value retains a function target's Thumb bit. No arbitrary “add map base
to every word” rule is used. Their predicted words remain analysis records, not
relocated firmware bytes.

The two missing definitions remain explicit branch uses:

- `runtime_placement_submit`: symbol index669, `.text.submit+0xfc`.
- `runtime_placement_model`: symbol index667, `.text.model+0x16`.

Neither receives an address, Thumb-state assumption, body, success stub, range
verdict or size allocation. Their eventual implementations may consume code or
require placement changes; their range/state/veneer cost cannot be certified now.
The map's168-byte present-section append span excludes these costs. This review
also does not cover nonrelocated hardcoded import literals or dynamic indirect
calls; those remain under their separate existing source/ABI contracts.

Subject ET_REL SHA-256:
`a38a9dedaa3bbe5cb97462bf00c67cb385ed35e47caf84d37abf84f4acfa9897`.
[checks.json](checks.json) contains all459 per-use records, exact input hashes,
duplicate-name witness, addends, predicted values and all unchanged-file checks.
The candidate, saved map, strict-attempt marker, prior map receipt and all195
canonical inputs remain exact. Placement count remains3; there is no executable
or final-relocation/backend/physical-completion validation. `flash_ready=false`.

Reproduce without linking:

```sh
/usr/bin/python3.13 analysis/r11c-1304-stock/step-removal-review/menu-variant/layout-review/relocation-feasibility/check_relocations.py
```
