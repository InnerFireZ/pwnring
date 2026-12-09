# Conditional scalar-entry redirect feasibility

**Mechanics feasible; no allocation or production provider.** Both exact
current-stock17 scalar entries can reach two Thumb1 literal veneers in the
already-qualified callback interval. The current104-byte name helper occupies
that interval, so it must first move through a separately reviewed actual link.
No name helper, firmware linker, patch plan or allocation was changed here.

Original SHA256:
`2d0f480efde36a17bdd1896020fff2a4f2b3105da72077b1d0b9664a29aaf1c2`.
Existing source qualification is
`../display-transport-port/model-producer-review/alias-closure/chunk3-checks.json`.
Only its two scalar setters were inspected; no caller body was expanded.

## Exact entry and veneer plan, conditional on vacating the slot

| Entry | Whole original body | Proposed2B B16 | Destination | PC-relative delta |
| --- | --- | --- | --- | ---: |
| `83ae10` | `f249002808707047` (8B) | `18e5` | `83a844` | -1488 |
| `83ae1e` | `ef4908737047` (6B) | `17e5` | `83a850` | -1490 |

Both even deltas fit Thumb1 B16 range -2048..2046. Only the first original
instruction would be replaced. All remaining original bytes, neighboring
getters, and shared literal `83b1dc =20dbc0` stay pinned.

Each twelve-byte veneer is:

```asm
push {r0,r1}        //8 transient stack bytes; alignment retained
ldr  r0, literal
str  r0, [sp,#4]   //overwrites saved stack slot, not liveR1
pop  {r0,pc}       //restoresR0; tail jumps with originalLR/flags
literal: .word UNBOUND_Thumb_mutation_provider
```

Code bytes are `03b40148019001bd`; provider word follows at offset8. Planned
literals are at `83a84c` and `83a858`. Both pointers must resolve to genuine
Thumb code symbols, with bit0 set. Relocations are `R_ARM_THM_JUMP11` (102) on
the two entry branches and `R_ARM_ABS32` (2) on the two provider words. The
relocatable prototype has **exactly two undefined mutation-provider symbols**.

The combined veneer footprint is24B, conditionally within `83a844..83a85c`.
This is not currently free space. Adjacent accepted callback disable entries
at `83a842` and `83a8ac` must remain unchanged. Eight transient stack bytes must
fit the actual caller's available stack before adoption; SP is restored before
the future provider starts, so that usage is not added to its frame depth.

## Original observable contracts the future provider must satisfy

| Entry | Original effects and return observables |
| --- | --- |
| `83ae10` | Stores low8 of inputR0 at `20dbc0`; leaves full32 R0 unchanged; R1=`20dbc0`; returned NZCV are from `CMP R0,#0` using **full32 R0**, not the stored byte. |
| `83ae1e` | Stores low8 at `20dbcc`; full32 R0 unchanged; R1=`20dbc0`; incoming flags preserved. |

Other registers, LR and SP are unchanged by each original body. The veneers
preserve **all** entry registers/LR/SP/flags at the provider boundary, allowing
that future implementation to receive the original state. They do not establish
its mutation/revision behavior or guarantee its eventual return observables.
Those wrappers remain UNBOUND and need their own qualified implementation.

## Tiny compiled-native check

```sh
/usr/bin/python3.13 analysis/r11c-1304-stock/scalar-entry-redirect-review/check_redirect.py
```

PASS:32 original-versus-redirect pairs,64 native executions. The CortexM0+
assembler/linker emits exact2B branches and12B veneers. Four inputR0 patterns
include `100` (stores0 but CMP is nonzero) and negative full32 values; four flag
patterns exercise both callerLRs and aligned SP positions. Complete register
and flag state agrees at the fixture-provider boundary and after return; config
bytes match, caller frame and redzones survive. No literal executes as code.

The only linked providers are **temporary fixture copies of the original
scalar behavior**, used to compare mechanical equivalence. They are explicitly
not revision/mutation wrappers, success providers or production addresses.
Fixture-only Thumb words are `848001` / `848021`. The temporary ELF is removed;
no OTA/image/APK, runtime source, device action or allocation is produced.

`redirect-checks.json` records exact encodings, relocations, source guards and
hashes. Original stock/whole setter bodies/shared literal and original callback
range hash are checked before running. Actual name-helper relocation, final
code mapping/provider binding, stack budget and all normal release gates remain.
`mutation_provider_bound=false`, `allocation_performed=false`, `flash_ready=false`.
