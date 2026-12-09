# CURRENT — original bulk-body resume prerequisite

**The source-backed entry/resume mechanism works in the isolated native fixture.** The single original bulk function can keep its entire body at its original addresses while an independently callable near proxy emulates its original PUSH and branches to entry+2. This provides a native-body call boundary for a future outer revision wrapper; no wrapper, core binding, allocation or firmware patch is supplied here. `flash_ready=false`.

Current stock17 original SHA256 is `2d0f480efde36a17bdd1896020fff2a4f2b3105da72077b1d0b9664a29aaf1c2`. The original file is checked unchanged after execution.

## Exact mechanics

| Item | Bytes / address |
| --- | --- |
| Original entry | `83ae8e:10b5`, `PUSH {r4,lr}` |
| Resume point | `83ae90:0446`, `MOV r4,r0` |
| Original final store / return | `83aed6` writes final schedule halfword; `83aed8:10bd`, `POP {r4,pc}` |
| CALLBACK_F definition | `83a844..83a8ac`,104 bytes, conditional existing retirement range |
| Entry B16 to F | `83ae8e:d9e4` targets `83a844` |
| Direct resume fixture at F | `83a844:10b523e3`: original PUSH, then B16 to `83ae90` |
| Independently callable proxy example | `83a84c:10b51fe3`: original PUSH, then B16 to `83ae90` |

Both short branches are within Thumb B16 signed range. B16 and PUSH do not change flags. The only instruction relocated is the PC-independent original PUSH. The actual body remains `83ae90..83aeda`; its branches and BL return addresses remain original. Its sole PC-relative data load remains `83aebc ->83b1dc`, whose word is `20dbc0`. No literal is copied or translated.

The example callable proxy is at F+8 so a future entry relay could occupy separate preceding bytes. The fixture does **not** invent that relay's wrapper target. It separately proves (a) original entry B16→F with a direct PUSH/resume there, and (b) a caller invoking the F+8 proxy with its own LR. The eventual combined relay/wrapper arrangement is unbound and untested. No actual vacancy or placement of these example bytes is asserted; the reviewed range preconditions and future strict map/byte guards remain necessary.

## Stack and observed ingress

The complete76-byte function has no explicit SP-relative operand, local stack allocation, or caller-stack argument read; its only implicit stack operations are the original PUSH/POP. R0 is the input-record pointer, retained in R4. Already-qualified setters execute unchanged. The fixture also monitors the caller's argument area and finds no reads there for its valid disjoint records. A proxy call with SP lower by64 bytes and a different return target preserves results; no original-body caller-stack argument dependency is found.

The full supplied-original direct branch scan finds one external call, `82acac ->83ae8e`, four ordinary internal branches, and no external direct branch into entry+2..end. A byte-aligned fixed-address-word scan finds no entry/interior pointer word. Caller `82acac` is not followed. This is finite observed-ingress evidence; no absence claim about arbitrary computed or inherited targets is needed or made.

## Focused comparisons and future boundary

Eight input/flag/mask combinations each execute the original entry, entry-B16/PUSH/resume, and independently callable lower-stack proxy: **24 native executions / eight triple comparisons**. They cover normalization/clamping, wrapping/zero schedule values, initial NZCV variants and prior PRIMASK0/1. Configuration bytes, input preservation, native helper argument/call order, global store order, R0–R3 outputs, final NZCV, PRIMASK, callee-saved registers and stack/redzones match. Only the already opaque notification `82c7c2` is substituted; it deliberately clobbers caller-saved registers and flags identically in each run. No peripheral/ROM/security caller implementation executes.

In every run notification17 precedes the final schedule stores, and proxy return follows `83aed6`. Thus a future wrapper may begin tracking before calling this proxy and commit **after it returns**, without cloning the native writes or moving notification. It must still preserve original writes/return behavior when tracking fails and preserve the required native outputs/flags across bookkeeping; none of that outer wrapper is qualified by this proxy-only comparison. Its source-owned token, native hook, boot ordering, PRIMASK privilege/context and integrated fit remain separate review work.

`resume-checks.json` records exact encodings, body hash, literal/reference inventory and all comparisons; `bulk-function.txt` is the sole function listing. `check_resume.py` changes bytes only in independent Unicorn instances, never in the original file or a firmware artifact. The callback retirement contract and historical linker definition are pinned in `checkpoint.json` as provenance; prior range tests are not rerun. No core/hook/driver/RAM/canonical change or approved image exists from this task.
