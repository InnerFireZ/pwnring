# CURRENT — output/arithmetic closure; 676-byte proposal awaits root review

Read `OUTPUT-CLOSURE.md` and `output-checks.json`. Initializer and mixed-output
readers described as pending below are now classified. The initial bounded
checkpoint follows as history. Current comparisons cover 560 direct cases,
9,800 driver frames, seven profile modes and 140 equal independent native
contributions. Root's70-instruction proof closes the two additional numeric
variants; the current comparison executes them instead of modeling them.
Only magnitude-sqrt and exact passed clear semantics remain modeled.
No canonical change, capacity selection or root approval is implied.

# Initial bounded checkpoint — 676 bytes potential, not yet qualified

Original current stock17 is pinned by SHA256
`2d0f480efde36a17bdd1896020fff2a4f2b3105da72077b1d0b9664a29aaf1c2`.
All execution is isolated Unicorn with synthetic RAM. No canonical source,
firmware package, device, ROM body, BLE, authentication or lifecycle work occurs.
Root's closed REA session supplied the decompilation hypotheses under
`../rea-step-slice/`; original instructions remain authoritative. This checkpoint
uses the binary-reverse verification workflow and the smallest source-only
Ponytail prototype. No shared target or annotations were changed.

## Selected five-function slice

| Function | Instruction-backed role and retained requirement |
| --- | --- |
| `83f240` | Returns 0 for signed magnitude below 880 or signed interval below 5; every normal post-guard exit returns 1. Removed work updates acceptance/filter statistics and may call the sole observed step emitter `83f068`. Proposed replacement is the exact 20-byte predicate. |
| `83f0e8` | Updates `20dc28` before testing signed interval against 5. Every normal post-guard exit returns 1. The selected 48-byte replacement retains the exact original wrapping EWMA arithmetic and original native divider call, then returns the same predicate. A constant-success or predicate-only replacement is unsuitable. |
| `83f8e8` | Adds emitted delta times coefficient bytes `20dbe1/e2` to halfwords `20dbe4/e6`. No vector/activity/threshold writes occur in this leaf. These are derived outputs; physical units and all downstream ownership are not established by that arithmetic alone. |
| `83f904` | Retained peak helper reads the nine-halfword ring at `20dc0e` and index `20dc0c`. Its actual unusual return restores R1 to workspace base `20dc08`. Actual instructions execute in both fixture variants. |
| `83f42c` | Retained min-window helper maintains the distinct `20dc68` region. Its instructions execute unchanged in both fixture variants. |

The root's independent `coefficient-scale-checks.json` proves 13 native cases
for retained `83e918`, using actual `83f594` and native divider instructions.
That helper reads `20dc28`, so the selected variant preserves this word after
**every** call, including intervals below 5. No coefficient observation is waived.

## Candidate ranges and exact ABI

| Retained entry | Replacement size | Potential range, end exclusive | Bytes |
| --- | ---: | --- | ---: |
| `83f0e8` | 48 | `83f118..83f240` | 296 |
| `83f240` | 20 | `83f254..83f3d0` | 380 |

Both ranges are four-byte aligned. These are potential addresses only; no
link placement, capacity selection or fit is claimed. `closure-checks.json`
contains original prefix bytes, compiled replacement bytes and range hashes.

The smoothing helper preserves the original 24-byte push/pop frame and the
divider BL at `83f0fe`. The leaf predicate uses no stack and preserves all saved
registers. Driver call `83f734` compares R0 at `83f738` before using its result;
the next instruction overwrites R0 from saved R5. Driver call `83f7a4` compares
R0 at `83f7a8`; its later R1/R2 uses overwrite those registers first. Returned
flags are overwritten by these original CMP instructions. Actual whole-driver
continuations, saved registers, SP and upper/lower stack guards are compared,
rather than assuming generic AAPCS proves native volatile-register liveness.

Full halfword branch/ADR/PC-load scans and full byte-aligned pointer-word scans
find only these two external function entries. Two apparent BLE branches at
`83f000/83f020` are pinned data words `20dd74`, with real PC-relative consumers
at `83efe2/83f00c`; they are explicitly recorded, not ignored as unexplained
ingress. Literal consumers inside the proposed ranges belong to the replaced
functions. No external literal consumer is silently permitted.

## Runnable proof and its limits

```sh
/usr/bin/python3.13 analysis/r11c-1304-stock/step-removal-review/calculation-retirement-review/check_predicates.py
/usr/bin/python3.13 analysis/r11c-1304-stock/step-removal-review/calculation-retirement-review/check_closure.py
```

The compiled-source proof passes 560 direct original/replacement comparisons,
covering signed guard boundaries and four initial EWMA words, then 7,000 actual
XYZ/driver frames across five synthetic profile modes. Retained RAM, including
EWMA, activity, threshold, vector fields and shared-reset behavior, agrees after
every frame. Both variants make the same ten shared-clear requests. Original
emitter calls total 300; patched calls and pending-step stores are zero. The
receipt separately records actual pending-step stores, because emitter entry
count is not the same thing as emitted count. This is no sensor accuracy claim.

Actual current native divider and coefficient/peak/min-window code executes.
Magnitude square root and soft-double arithmetic are modeled; the existing
clear boundary is modeled as zeroing exactly its passed 348-byte range. No ROM
bytes execute. Profile/input vectors and all RAM are synthetic. Cold-start
comparison does not establish arbitrary live-state hot patching.

Equality excludes the explicitly listed calculation/progress/derived-output
fields in `check_predicates.PRIVATE`; the fixture also rejects any observed
read of those fields from retained code. That dynamic check is not sufficient
to qualify their complete external ownership. `data-closure-checkpoint.json`
records all observed workspace/pending-base literal users, caller byte pins,
and the precise remaining gates:

1. Independently classify the short workspace reader at `83f5ce` (root owns it).
2. Close downstream readers/ownership of coefficient bytes `20dbe1/e2` and
   emitted-step-derived halfwords `20dbe4/e6`; their missing updates must not be
   assumed harmless to an unknown retained consumer.
3. Obtain independent range/ABI/state review, then actual offline placement if
   approved. Static scans do not disprove every possible computed alias.

No new function queue is opened automatically. At this bounded checkpoint,
**qualified reclaim remains 0 bytes; 676 bytes remain potential**.
`flash_ready=false`; no approval, package, asset, hardware or boot claim.
