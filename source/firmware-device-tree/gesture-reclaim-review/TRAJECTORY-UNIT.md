# Closed trajectory unit for offline packing tests

**820 raw bytes qualify for offline packing tests**, conditional on both
entry-preserving disable patches below. Root approved this bounded contract for
offline integration after independent dispatcher checks. Production integration
remains required. The original low-level mouse/consumer helpers remain intact.

Original current R11C_1304 stock17 SHA256:
`2d0f480efde36a17bdd1896020fff2a4f2b3105da72077b1d0b9664a29aaf1c2`.
VA minus825fb0 is the file offset. No old-ring offsets were used.

| Overwrite range, end exclusive | Bytes | Original SHA256 |
| --- | ---: | --- |
| 83864a..8386be | 116 | 037462799153db06b2abe572e1b96e31fa7683259d5e69251851d08772670f22 |
| 8386c0..838754 | 148 | 15fdda03a7df2091201665d7b81d04172d03188e9018aa6ec03b8cedf22fbb08 |
| 845454..845680 | 556 | b6398a37c0b4fbebdda1e8f58a7654d228d6adf1fb2fc02d2dbb46a15ec3a980 |

Required disable patches, excluded from those ranges:

- 838648: expected `70b5` (callback PUSH), replacement `7047` (BX LR).
- 8386be: expected `10b5` (starter PUSH), replacement `7047` (BX LR).

Both callable entries remain no-ops, preserving SP and every register. No outside
branch redirection is needed. Custom symbols must begin inside overwrite ranges,
never at either retained entry. With four-byte section alignment the first range
loses two initial bytes:818 bytes before further placement costs. This is not a
final fit claim.

## Closed graph and boundaries

Five parent bodies were inspected:838576..83860a,83860a..838648,
838648..8386be,8386be..838754 and838754..8387ca. Compiler switch data was separated
from instructions. The two reclaimed bodies have no inline literal pool.

8386be selects one of eight directional trajectory arrays, initializes counters,
then calls timer829c90 with callback838649, periodically at40ms (mouse) or60ms
(digitizer). Its sole external direct caller838794 is in838754, passing vectors
(0,-1,selector) or(-1,0,selector), then returning at838798. Caller838a9a branches
to838ac2, decrements a loop counter and either reloadsR0 for the next action or
returns. The starter result is unused along this observed chain.

838648 indexes the selected array, sends through the existing mouse/digitizer
formatter, decrements its own count and stops its own timer. Only address word
83895c=838649 references this callback; only83874a in the disabled starter loads
that literal. No other direct branch/ADR into either body/interior was found.
Retaining the callback entry also preserves a safe normal entry invocation.

| Array start | Records | Stride | End exclusive |
| --- | ---: | ---: | --- |
| 845454 | 6 | 6 | 845478 |
| 845478 | 6 | 6 | 84549c |
| 84549c | 7 | 6 | 8454c6 |
| 8454c6 | 7 | 6 | 8454f0 |
| 8454f0 | 13 | 8 | 845558 |
| 845558 | 13 | 8 | 8455c0 |
| 8455c0 | 12 | 8 | 845620 |
| 845620 | 12 | 8 | 845680 |

Extents follow actual starter addresses/counts and callback strides. The callback
uses0..N-1 before decrement-to-zero stop; mouse zero-frame retry repeats the same
index. Only address words838954=8454f0 and838958=845620 reference these arrays;
all eight PC loads of those anchors lie in the disabled starter. Preserve the
shared literal pool838950..838960 itself.

The aligned encoding scan found two ADR-like matches in existing CRC data
8450e8..8452e8 and a branch-like match845a5e in the current HID ReportMap. CRC
recurrence and the independently extracted current ReportMap hash classify those
as data. No concrete unresolved ingress remains. Arbitrary computed interior
pointers are not globally disproved; none was observed in this bounded unit.

## Preserved behavior and cold startup

Tap/media/action dispatchers838576,83860a and838754 remain intact, including their
nontrajectory calls. Keep mouse/click/consumer helpers829cec..829dfc, native
GATT83c0d2, stock HID maps/tables/callbacks, subscription handling, timers and
physical button/hold paths. This removes directional trajectories, not every
original tap/media action. Custom keyboard owner/CCCD/neutral-read/queued-release
guards are unaffected by these ranges.

State20d814..20d82d, timer handle20d818 and remaining count20d829 lie in original
cold-zero BSS208754..20df68 (current words826734/826730 plus existing boot proof).
The disabled starter creates no timer; the disabled callback reads no array.
State RAM remains allocated and zeroed. This contract requires a fresh firmware
boot; live hotpatching an active trajectory is not qualified.

Neighbor guards preserve838646's preceding POP,838754's next PUSH, literals
838950..838960, four bytes845450..845454 and eight bytes at845680. All other stock
bytes must remain unchanged except separately reviewed existing package patches.

Run `/usr/bin/python3.13 check_trajectory_unit.py`. Three focused static checks
pass: five boundaries/instruction mappings; observed branch/pointer/ADR/literal
closure; array extents, ignored return, neighbor boundaries and cold BSS.
`trajectory-reclaim-contract.json` contains machine-readable review inputs;
`five-parents.txt` contains instructions. Root's independent
`check_disabled_dispatch.py` passed28 actual native selector comparisons and2
retained-entry cases, with reclaimed interiors poisoned. The native switch helper
executed; unrelated calls, saved registers and SP were preserved. Selectors were
controlled and external actions/timer creation recorded without device effects.
`disabled-dispatch-checks.json` records that separate root witness.

Qualification is for offline allocation/packaging tests only. android_setup_ui
owns explicit range integration under root approval. This worker patched no stock
image or production file and performed only static checks. Root's independent
native-emulator witness performed no live device or payload execution. Hardware
behavior and an actual linked candidate remain untested. `flash_ready=false`.
