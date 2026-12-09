# Provisional present-section map; executable correctly refused

Root's revised **single final strict-link attempt** produced an addressed failure
map. All19 positive allocated outputs fit their specified fixed regions without
overlap, and all179 defined functions,27 roots and both staging exports appear.
The link fails only for the genuine `runtime_placement_model` and
`runtime_placement_submit` symbols. **No executable was created.**

The map ends APPEND at `0x849f58`, leaving168 bytes before `0x84a000` for the
**present sections only**. Missing provider code is absent from this count.
This is neither final executable fit nor proof that relocation, runtime display
ownership, normal-model provenance, hardware activation or physical completion
works. It is useful addressed geometry for the currently supplied sections.

The combined unaddressed ET_REL input is
`numeric-step-menu-combined.o`, SHA-256
`a38a9dedaa3bbe5cb97462bf00c67cb385ed35e47caf84d37abf84f4acfa9897`,
14795 raw flash bytes. Inputs are exact tested numeric50acb and the reviewed34B
menu object40fa82e5. Local llvm-objcopy removes **only** the original12B/14B menu
text sections; no associated old unwind sections exist. New16B CANTUNWIND metadata
is checked then discarded by the unchanged component script during truthful
relocatable combination. No GC, LTO, ICF, export stripping or fake definitions.

Every nonmenu allocated input section retains its original bytes, flags, size and
alignment. All179 function names/bindings/types/visibility match. All459 ordinary
allocated-input relocations match the numeric input exactly after normalization
by source section/offset/type/target symbol/target section/symbol-relative value.
Both undefined ports remain real relocations. Details are in `combine.json` and
`strict-map-checks.json`.

The root-prescribed whole-section arrangement uses only the previously reviewed
slots plus the root-reviewed676-byte calculation ranges:

| Output | Address range used, end exclusive | Used / region bytes | Whole-section members |
| --- | --- | ---: | --- |
| RECLAIM_A |83864a..8386b0|102/116|pwn_placement_submitted|
| CALLBACK_E |83a7a8..83a840|152/154|prepare136 + public invalidate16|
| STEP_X |83f118..83f222|266/296|exit_mode118 + menu34 + request98 + preempt16|
| STEP_Y |83f254..83f3ba|358/380|command216 + poll86 + normal56|

Actual selected sizes differ from the rough planning estimates: numeric prepare
is136 rather than124; command is216 rather than about228. Both prescribed slots
still bound them. The16B `pwn_placement_invalidate` is used; the distinct18B static
`invalidate` remains in APPEND. Other existing slot selectors remain unchanged.
No adaptive rearrangement or fourth placement attempt occurred.

Every source allocated section is accounted for exactly once in the saved map.
The two typed merge sections appear as LLVM `<internal>` inputs; analysis accepts
only `.rodata.cst16` (16B/MERGE16) and `.rodata.str1.1` (11B/MERGE1), with exact
source sizes and no writable/executable flags. The empty forbidden output is
omitted by LLD; the actual combined writable-input set is verified to contain
only the600-byte queue. There are no unrecognized positive addressed outputs.

The queue maps to `0x20e87c..0x20ead4` exactly. Each input alignment, output region
bound, global non-overlap and protected retained entry/prefix/neighbor is checked.
Original range hashes and retained48B/20B calculation-prefix expected bytes match
the pinned stock17 image and root contract f4e3be9b…ede5a3e. Callback/sender source
contracts and all195 canonical source pins also match. Prefix replacements remain
prospective prerequisites; the original image was not modified or serialized.

The command uses normal `--no-undefined --fatal-warnings --orphan-handling=error`
and writes the failure map, without `--unresolved-symbols=ignore`, synthetic
provider definitions or an output image. `strict-attempt.json` records its one
invocation. An existing marker makes later checker runs analyze the saved map
only, not execute another link. Two parser adjustments recognized the real typed
merge rows and omitted zero-size forbidden output; neither caused a relink or
relaxed source/writable/layout bounds.

Run the saved-map verification:

```sh
/usr/bin/python3.13 analysis/r11c-1304-stock/step-removal-review/menu-variant/layout-review/strict_map.py
```

This consumes all3 authorized placement attempts: two earlier ET_REL method
probes, then this strict failed-link map. No more attempts, package, serializer,
OTA, canonical script/195-input edits or approval. Only isolated offline geometry
is reviewed here; the676-byte contract remains limited to that use.
`present_section_map_bounds_checked=true`,
`relocations_or_backend_cost_or_final_fit_validated=false`, `flash_ready=false`.
