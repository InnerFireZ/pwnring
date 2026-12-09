# Small step producer retirement; larger path not isolated

**Offline-only proposal:28 raw bytes, awaiting root review.** This cannot close
the407-byte staged deficit before backends. No larger step-only algorithm range
is qualified by this chunk. No canonical/runtime/packing edit, firmware image,
device, ROM, authentication/lifecycle or configuration work occurred.

Exact current stock17 SHA256:
`2d0f480efde36a17bdd1896020fff2a4f2b3105da72077b1d0b9664a29aaf1c2`.
Root accepted page2 identity only before this chunk; this new retirement proposal
has no prior approval. `retirement-checks.json` is the machine-readable range,
entry patch, original hash, neighbor/shared-code guards and test receipt.

## Concrete small-range contract

- Retain entry `831a84`, changing exactly `5849` (LDR R1,base) to `7047` (BX LR).
- Candidate overwrite range is end-exclusive `831a86..831aa2`:28 raw bytes.
  Four-aligned start leaves26; rounding each usable length down to4 leaves24.
  Actual linker placement is a separate check, not the sum of this capacity.
- The only observed external BL remains `83315e -> 831a84`; the internal BLS
  `831a94 -> 831a98` disappears with the overwritten body. Independently rerun
  branch/ADR/full-file byte-aligned pointer-word scans find no other ingress.
  Arbitrary computed ingress is not globally disproved.
- Preserve both shared literals `831be8`/`831bfc`, epilogue `8317e6`, helper
  `83fc30`, caller continuation, and adjacent functions. Their exact bytes are
  guarded in the receipt; none is reclaimable here.

The old producer adds a delta to step word `20bb14`, caps at99999, and calls
`83fc30(1,delta)`. The actual type1 switch case of that helper increments a
separate16-bit accumulator at `20dd6c`. The helper also has distinct word/timing/
flag cases, so it remains shared and is not deleted. Both step accumulators are
intentionally left unchanged by the proposed producer retirement; no other
application globals may differ in the tested caller window.

The caller at `833162` immediately loads a new R0 from a mode byte at `20ba2c`,
then compares it with2 before either retained continuation. It does not consume
the producer's R0 or condition flags. The new entry is a normal Thumb leaf with
unchanged SP and callee-saved registers; R0–R3, R12, LR and condition flags are
caller-clobbered under the existing ABI. Tests compare the live R0, saved
registers, SP, redzones, retained state, flags at the branch and next PC. They do
not require equality of dead volatile values left by the original helpers.

## Focused actual-instruction proof

```sh
/usr/bin/python3.13 analysis/r11c-1304-stock/step-removal-review/check_retirement.py
```

PASS:40 original/stub comparison pairs,80 native executions. Four step/delta
vectors cover zero, ordinary increment and saturation; five mode-byte values
exercise both caller branches, with two initial NZCV states. The original
producer, actual type1 helper/switch, shared POP and actual caller continuation
execute. The proposal replaces only its entry and poisons all28 interior bytes;
any execution or read of poison fails. All other application globals match after
excluding the two intentional step accumulators. Saved registers, SP, upper/lower
stack guards, branch flags and next PC match. Runtime does not enter any peripheral,
ROM or next unrelated callee. All input/RAM is synthetic.

This is not whole-upstream, whole-boot, physical sensor/display or complete
step-removal evidence. The script begins at actual BL `83315e`, with its bounded
arguments, and stops at `83316a` or `83317a` before the next unrelated call.
Broader source chronology and hardware behavior are not inferred.

## Five selected functions and larger-path limit

| Function | Finding |
| --- | --- |
| Upstream `832fec` | Processes queued XYZ samples with device-specific axis conversion, charging and multiple independent output paths. Its continuations include other accumulator updates, an ordinary stock action and sensor/timer paths, with a shared return outside its immediate code span. It is not a step-only whole-function deletion target. |
| Helper `83fc30` | Actual type1 updates `20dd6c`; other switch cases update another word and flags. Keep the shared function, table and literal. |
| XYZ processor `83f48c` | Updates filtered magnitude, raw-axis history and averaged vector outputs, including fields based at `20dce8`, `20dbe8` and `208598`. It calls further shared processing. This chunk supplies no exclusive step-only ownership for those outputs or callees. |
| Output accessor `83f564` | Reads and clears independent byte `20dbdd`, consumed later in the upstream path. Its semantic ownership is not assumed to be steps; preserve it. |
| Step-delta accessor `83f5a4` | Reads and clears byte `20dbdc`; upstream processes or discards it depending on charging and continues other output handling. Preserve the read-clear behavior even when the small accumulator producer is retired. |

The larger candidate would require deleting shared dataflow or guessing ownership
of unqualified downstream outputs. No such range is offered. This is the stopping
boundary for this retirement branch, rather than another sequence of tiny-stub
probes or sensor/algorithm removal by association.

## Integration limits

This is partial retirement of one increment path, not complete removal of all
counter state or algorithms. Other producers/storage callers remain unqualified.
The user-required tap-menu skip of page2 and saved-page normalization still need
reviewed source integration with the existing heart-skip helpers, saved/current12
and0/4/6 behavior preserved. None is edited here. Whole feature retirement and
exact final fit must not be inferred from28 raw bytes. `flash_ready=false`.
