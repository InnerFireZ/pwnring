# Charging literal-family closure, chunk2

All seven remaining observed charging-base PC-load aliases from chunk1 are now classified locally in five units. The suspected structure-pointer escape at `83091e` is resolved: its complete stock17 body is the two bytes `7047` (`BX LR`). It reads no state, touches no register or memory, and forwards no callback. The old chunk1 uncertainty remains historical in its pinned receipt; this new proof supersedes it without changing that receipt.

Scope remains current stock17 SHA256 `2d0f480efde36a17bdd1896020fff2a4f2b3105da72077b1d0b9664a29aaf1c2`, ordinary application bodies only. No new hook, queue/prefix change, driver, canonical edit or device action. `flash_ready=false`.

## Five units and their actual pointer effects

| Unit | Classification |
| --- | --- |
| `83091e..830920` | Actual no-op return. The R1 structure base left by caller `828b46` does not escape this body. The native fixture preserves all four input registers and surrounding state. |
| `828bfe..828c12` | Forms a timer handle at `209aa0`, then calls existing timer boundary `829c90` with `(&handle209aa0, callback8289b7, 400, 0)`. No direct charging flag access; callback is the next unit. Timer implementation/context is not followed. |
| `8289b6..8289fa` | Initial numeric estimator. Alias load `8289bc` becomes R5=`209aa4`, but local stores target measurement halfword `209aa6`, numeric byte `209ab0`, and low-state byte `209ab3`. Persistent counterpart is `2089b0`, through independently loaded R6=`2089a4`. It does not write flag byte `209aa4`. |
| `8289fa..828b56` | Periodic numeric estimator. Resolves aliases `828a00`, `828a1c`, `828a30`, `828a64`. It reads `209aa4.bit0` to choose a branch. Stores target raw halfword `209aa6`, accumulator halfword `209a9e`, numeric byte `209ab0`, counter `209ab2`, low-state byte `209ab3`, update byte `209a9d`, and persistent numeric byte `2089b0`. None overlaps charging flag byte `209aa4`. The change notification's call to `83091e` is the proved no-op. |
| `8288a8..8288b2` read site | Alias pointer R0=`209a9c` is consumed by `LDRB R0,[R0]` at `8288ac`, followed by comparison/branch. It reads the separate initialization byte, not charging flag bit0, and the R0 pointer is destroyed by that load. Following branch/caller bodies are outside this unit. |

The periodic body's inline literal island `828ab0..828af4` is recorded as data, not decoded as executable instructions. Calls for raw measurement, conversion/readiness and numeric floating operations remain explicit opaque boundaries. The identified state bases remain in callee-saved R5/R6; local code does not explicitly forward them as pointer arguments to those helpers. Unspecified scratch-register contents do not establish an argument contract. This is local data-flow classification, not a claim that opaque implementations cannot access global state. The low-power query/action edges `827db8` and `82759e` are not followed; fixtures reject entering either boundary.

Observed ingress metadata, without following bodies: timer-registration entry has direct caller `829308`; initial estimator is referenced by timer callback word `828d1c=8289b7`; periodic estimator has direct caller `8271e6`; no-op has only observed direct caller `828b46`. Context/serialization at those callers is not inferred.

## Concrete generation-hook consequence

Across the complete observed `209a9c` PC-literal consumer family, the flag-changing operations now identified are:

1. `828cec`: the existing bit0 read/modify/write setter; preserve other bits and advance the source-owned owner generation only for the reviewed transition policy.
2. `828bf6 -> __aeabi_memclr(209aa4,16)`: the genuine silent reset/initialization operation; a wrapper can preserve that exact clear while invalidating the prior charging/display model. It must be included regardless of whether later review proves it cold-only.

There is no need to treat the estimator's percentage/counter/measurement writes as charging-owner changes. In particular, notification `82c7c2(12)` is also issued by numeric field updates and the separate numeric setter at `828b64`; using that message as a charging-transition substitute would invalidate on ordinary refresh data. The concrete flag store/clear sites avoid that conflation.

This closes the **finite observed literal-alias family** and the specific `83091e` escape, not every global producer contract. Source-owned hook implementation can target the two known operations after review, with operation+generation synchronization and explicit source tokens. Callback invocation context, any actual external helper mutation contract, source initialization/handoff, and the independent display/configuration producer synchronization gates remain open. No arbitrary-program absence proof is required or asserted.

## Focused evidence

`check_chunk2.py` passes nine native cases plus the fifth static read site: real no-op entry; timer argument construction; two initial-estimator paths; five periodic estimator paths across both charging branches. The numeric accumulator path substitutes declared floating-helper returns rather than following their bodies. Every tested estimator preserves the complete charging flag byte while changing only the locally identified fields in its region. Native saved registers, stack and redzone are checked. No previous fixtures are rerun.

The receipt `chunk2-checks.json` pins all five units, source inputs, observed references and substitutions. `chunk2-functions.txt` excludes the inline data island. Remaining observed charging-base load count is zero. Relevant configuration aliases from the parent producer review are the next bounded classification work; they were not added to this five-unit chunk.
