# Joint gesture/HID/step retirement: bounded dependency map

**0 additional bytes qualified. Joint ownership remains unresolved.** This chunk
does not prove that all formerly described "shared" outputs must remain. It also
does not establish that their users disappear after the approved retirements.
One alleged dependency is positively eliminated: `840724` is a constant-zero
stub. No canonical edit, deletion, image, device, ROM, native BLE/security/
authentication/lifecycle or configuration workflow occurred.

Current original stock17 SHA256:
`2d0f480efde36a17bdd1896020fff2a4f2b3105da72077b1d0b9664a29aaf1c2`.
The checked contracts retire only the directional trajectory engine at entries
`838648`/`8386be` and the original mouse/digitizer/consumer service/maps/senders.
They explicitly preserve shared/non-report actions and the custom keyboard.
They do not declare every sensor, activity-state or wake consumer retired.
Contract hashes are recorded in `consumer-checks.json`.

## Five selected ordinary consumers

| Consumer | Actual behavior | Joint-retirement classification |
| --- | --- | --- |
| `8316fa..831710` | Adds its input to word `20bb48`, then calls shared `83fc30` with type0; that adds the same amount to `20dd68`. | Independent from named step word `20bb14` and type1 accumulator `20dd6c`. Its feature identity/remaining consumers are **unknown**, not automatically retained health or automatically retired steps. |
| `833722..83373e` | Returns0 only when the existing link-result query is nonzero and byte `20bd94` is nonzero; otherwise1. | Shared gate has observed callers outside the candidate upstream. Its existence alone does not prove the upstream computation is required, and the retirement contracts do not eliminate its users. No protected caller body was followed. |
| `840724..840728` | Exact `00207047`: MOVS R0,0; BX LR. | No effective output. In the existing upstream's checked-nonzero branch, the type3 update is unreachable through this call. This must **not** be cited as a retained-dependency blocker. |
| `83f5b4..83f5c4` | Reads byte `20dbde`; returns1 iff it is at least125; does not clear it. | Feeds the upstream gate and sensor-state branch, whose eventual retained feature ownership is **unknown**. A threshold is not proof of steps, retired gesture recognition or a required wake feature. |
| `831aa2..831aaa` | Reads word `20bb34`. | Distinct from `20bb14` and `20bb48`. No direct BL caller was observed in this image. This accessor's presence is **not** proof of a retained dependency; no tiny-stub reclamation is pursued. |

For comparison, the previously recorded today-response duration getter `831a56`
reads halfword `20bb40`, not `20bb48`. Thus the new accumulator is not identified
as that named duration by the existing APK receipt. No sleep/health meaning is
guessed from neighboring field layout.

## Dependency edges established, not inferred

```text
832fec -> 83f564 -> byte20dbdd read/clear -> 8316fa
       -> word20bb48 and history type0 / word20dd68 [feature unknown]

832fec -> 840724 -> constant0
       -> conditional history type3 call not reached through this result

832fec -> 83f5b4 -> byte20dbde >=125
       -> 833722 gate -> conditional sensor-state changes
          and later sensor/timer paths [retained ownership unknown]

83f48c -> filtered/raw-vector state and averaged axes
       -> users of20dce8/20dbe8/208598 [ownership not closed]
```

The gate `833722` has observed direct BLs at `82d3b2`, `82d3c4`, `8328fe` and
`8331a0`. The constant-zero stub is called at `833146`/`83318a`; accumulator
`8316fa` at `833186`/`8331f8`; threshold accessor at `833198`. These are direct
instruction references, not a new analysis of link/lifecycle caller bodies.

Neither the current contracts nor this chunk ties the accumulator, threshold
branch and all vector-state consumers exclusively to disabled directional
trajectory or legacy mouse/digitizer/consumer output. Conversely, no concrete
retained UI/button/health owner for all those outputs is proved here. Their
classification remains unknown, so the larger ranges cannot be counted free.
This corrects the earlier overbroad implication that multiple output fields alone
establish a required retained feature.

## Runnable checks and scope

```sh
/usr/bin/python3.13 analysis/r11c-1304-stock/step-removal-review/joint-retirement-review/check_consumers.py
```

PASS:17 actual ordinary-consumer semantics/ABI cases. Three accumulator deltas
exercise the actual type0 helper/switch; four gate combinations check the exact
Boolean behavior; three constant-stub inputs remain zero; four threshold boundary
values test124/125 and endpoints; three independent-word values are returned.
Saved registers, SP and stack redzones survive.

All RAM and inputs are synthetic. The existing link query is substituted with
supplied Boolean results; its body is not executed or investigated. No ROM bytes,
device, health operation, callback installation or retired engine is run. These
checks establish local semantics, not hardware necessity or complete dataflow.

## Precise remaining ownership gap

Before a larger joint range can be proposed, the remaining consumers of words
`20bb48`/`20dd68`, the branch driven by `20dbde`/`20bd94`, and vector fields based
at `20dce8`/`20dbe8`/`208598` need a feature-backed ownership closure against the
actual retired entrypoints. Unknown consumers remain protected. Do not convert
this bounded uncertainty into either a retained-feature assertion or an allowed
overwrite range. No further tiny-stub proposal is made. The previously reviewed
28-byte producer proposal is unchanged and is not counted again.
`flash_ready=false`.
