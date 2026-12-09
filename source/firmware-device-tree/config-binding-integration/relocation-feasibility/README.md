# Saved-map relocation feasibility

Read-only check of frozen candidate `ed4e21a171ab9baf7a447fa621988acf82740111c362fa638f24099eecd8b9c6` and the existing configuration failure map. The previous symbol-index checker was reused. No linker, packer, provider substitute, native body, device operation, or canonical edit was used.

All 472 allocated relocations were classified:

- 438 `R_ARM_THM_CALL`, all encoded implicit addends `-4`: 436 mapped Thumb targets and two genuine undefined uses (`runtime_placement_model`, `runtime_placement_submit`).
- 34 `R_ARM_ABS32`, all encoded implicit addends zero, all resolvable from the exact mapped section plus symbol value. This includes the real revision-storage object; no absolute-symbol definition replaced it.
- No `SHN_ABS` imports, unsupported relocation types, interworking targets, or resolved calls requiring a veneer were found.

Resolution uses symbol table index and section index, not symbol-name lookup: the two distinct local functions named `submit` remain distinct. Resolved Thumb branches were checked against executable Thumb mapping symbols, decoded with the existing Capstone setup, and round-tripped through the existing M0 branch encoder. Minimum displacement is -129,830 bytes, maximum +129,658, maximum absolute 129,830, within the existing conservative ±4 MiB limit.

This indicates zero veneer bytes for the **resolved** uses in this provisional map. The two missing functions still have no qualified address, instruction-state, range, body size, or veneer cost. It does not perform final relocation application or validate a finished executable. The prior 24-byte present-section headroom therefore remains provisional and excludes missing backend costs.

`checks.json` contains every relocation record, implicit addend, exact symbol index, mapped target, predicted encoding (never written), and protected input hashes. All frozen configuration files, the canonical release status and all 195 canonical source pins remain unchanged. The configuration group's one map attempt and the three historical attempts remain unchanged. `flash_ready=false`.
