# Step-calculation output closure

The 48-byte prefix at `83f0e8` and 20-byte prefix at `83f240` leave **676
four-byte-aligned potential bytes**. No canonical image, placement, fit,
approval or hardware claim is made.

| Path | Instruction-backed behavior | Treatment |
| --- | --- | --- |
| `83f068` → `83f8e8` | Emitted step delta multiplies coefficients `20dbe1/e2`, accumulating in halfwords `20dbe4/e6`. | Intentionally stop step-weighted contributions with step calculation. |
| Independent `83f8bc` | Profile `20859e > 4` calls `83ebd0`, adds result to `20dbe4`, returns full32 sum. Other modes return input. | Preserve function, helper, profile branch and accumulator. |
| Only observed caller `830bcc` in `830b60` | Next `830bd0` overwrites R0 with14 before use, then loads original cadence operands. No absolute function pointer found. | Preserve caller; full return is dead, accumulator write remains live. Computed indirect calls are not globally disproved. |
| `83f584` / `83f574` | Read and clear `20dbe4` / `20dbe6`. | Preserve both. |
| Independent cadence `830c3e..830c54` | Drains both; forwards `20dbe6` value to `831aaa` and `20dbe4` value to `831ab6`. | Preserve entire caller/cadence and independent contributions. |
| Previously inspected shared continuation `83314a/14e`, `83316a..176` | Charging path drains/discards both; accepted-step path forwards to the same total-add helpers. | Preserve all instructions and unknown upstream behavior. |

Exported total-add leaves `831aaa/831ab6` add to words `20bb2c/20bb24`.
Today getters `831c3e/831c44` return `20bb24` / `20bb2c` divided by100, placed in
frame bytes7..9 /10..12 by the preserved serializer. Named supplied QRing
`TodaySportDataRsp.acceptData`, after already-proved command-byte removal,
decodes these as calories / walk distance. Thus only **step-weighted
contributions** stop; independent inputs, drains, totals and response functions
remain. No accumulator or coefficient byte is forcibly cleared or fixed.

The independent producer `830b60` has only observed direct call `830d12`,
inside that same cadence function. The 168-instruction normal-return CFG proves
both output drains dominate this call, irrespective of pending-step value.
Thus independent production cannot continue while bypassing the unchanged drain
on each producing invocation. Existing step-gated upstream drains also remain;
this does not claim identical report timing after step contributions disappear.
The saved distance delta also feeds this cadence's session-distance fields and
fractional carry; saved calorie delta feeds its session-calorie field. Those
consumers stay and receive the same independent contributions. Their omitted
step-weighted increments are intentional, not separately deleted activity code.

Root's `initializer-checks.json` closes `83f5ce` as reset/init user `83f5c8`.
Three RAM-pattern cases execute profile/mode/flag leaves and divider with no
application-state reads. Clear remains `20dbe8`, length `0x15c` = **348 decimal**,
end exclusive `20dd44`. Earlier prose said352; executable bounds were correct.

Independent `math-boundaries/math-checks.json` closes 369 APP instructions for
`83df6e` plus local tail, `83df84`, `83de78`: no calls/global/peripheral access;
only own stack/numeric literals. Input liveness excludes stale profile-pointer
use. Actual helpers now execute in independent-contribution comparisons. This
is not a ROM import or assumed purity from float-shaped arguments.

`check_outputs.py`: four actual paired drains/typed-total cases including wrap,
plus sixteen `83f8bc`/caller cases. Only these caller-liveness cases substitute
chosen `83ebd0` returns to test full32 return versus low16 accumulation. Native
division executes for total getters. Exact source pins connect named fields.

`check_predicates.py`: 560 direct comparisons and9,800 XYZ/driver frames in seven
synthetic profile modes. Modes5/6 include140 **actual** independent additions,
equal modulo accumulator width between variants. Exact smoothing, activity,
threshold, vector/reset state, saved registers/SP/redzones agree. Original
420 emitter entries produce413 pending stores; patched counts are zero.
Fourteen identical shared clears occur. Fixtures prove no sensor accuracy.

Comparison exclusions denote retired calculation/progress state and omitted
step-derived contributions; they are not a blanket RAM-ownership waiver. The
live mixed-accumulator read at `83f8cc` is explicitly retained and qualified by
these output/caller checks. No independent storage or consumer is reclaimed.

Root's additional `calibration-math-checks.json` closes70 APP instructions for
`83df7e` / `83dee4`, including the exact disjoint shared tail. Its sole documented
checker adaptation replaces a contiguous-body assertion with the exact reached
instruction-address set; branch/frame/SP/memory/liveness/source refusal checks
stay. No calls or non-stack/nonliteral/global access exists. The current driver
comparison executes both actual variants, removing their earlier models.

Remaining limits are magnitude square root and exact-range clear semantics,
which stay explicitly modeled. No ROM body executes. Static ingress scans do
not disprove every computed alias. No hot patch/boot/fit/physical result is
established. `flash_ready=false`. Local data/return closure is complete for
independent root review; the proposal does not grant packing or release approval.
