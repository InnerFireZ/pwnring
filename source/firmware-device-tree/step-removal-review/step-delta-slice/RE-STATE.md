# Actual step-delta slice: writer identified, independent algorithm not yet qualified

**0 additional reclaim bytes.** The actual pending-step writes are now identified:
`83f0b0` and `83f0c2` in emitter `83f068`. Its only observed direct BL caller is
`83f3a6`, inside `83f240`. The next calculation boundary is concrete; no whole
XYZ-processing deletion or retirement contract is inferred from this mapping.

Original current stock17 SHA256 is
`2d0f480efde36a17bdd1896020fff2a4f2b3105da72077b1d0b9664a29aaf1c2`.
Source snapshots/hashes are in `slice-map.json` and `five-functions.txt`.
No canonical edit, image, device, native ROM body, BLE/authentication/lifecycle,
configuration or shared REA-target change occurred. Root owns the independent
analysis-only Ghidra session; this worker used original-byte exports and isolated
instruction fixtures only.

## Writer and calculation chain

```text
83f48c (shared XYZ entry)
  -> 83f5f4 (filtered-magnitude/state driver)
     -> 83f240 at83f734
        -> 83f068 at83f3a6
           -> writes pending byte20dbdc at83f0b0/83f0c2
  -> existing later source flow reads/clears20dbdc through83f5a4
     -> actual source-proved total-step increment831a84
```

The emitter accumulates an initial accepted batch or steady accepted deltas into
byte `20dbdc`. It also changes step-progress fields, calls coefficient helper
`83eb20` and forwards the emitted amount to derived-output helper `83f8e8`.
The derived helper is not qualified in this chunk. Callee return values and
side effects cannot be silently assumed away for retirement.

The direct-literal lead `83eb20` is **not** the pending-step writer. Its inspected
switch paths compute derived coefficient bytes at `20dbe1`/`20dbe2`; all its
default continuation through `83ebba` is recorded as well. No physical meaning
is assigned to profile fields merely from their offsets.

## Five selected functions

| Function | Finding |
| --- | --- |
| `83f5f4..83f7f0` | Driver maintains filtering/peak/state history, calls `83f240` and `83f0e8`, updates activity byte `20dbdd` and threshold byte `20dbde`, and may clear shared workspace. Its whole entry cannot be called a dedicated pending-step calculation without preserving these other effects. |
| `83eb20..83ebbc` | Coefficient helper; shared callers include a separate call at `83f832`, so no deletion follows merely from the emitter using it. |
| `83f3d0..83f3fc` | Maintains/reset step-progress bytes based on attempts/counts. It does not directly write pending byte `20dbdc`. |
| `83f400..83f422` | Progress predicate/reset against a profile threshold. It has callers at `83f21e`/`83f25e`; their complete calculation contract remains unexamined here. |
| `83f068..83f0e0` | Actual pending-step emitter,120 address bytes. Both writes to `20dbdc` are proved; source/API/retirement closure of its sole algorithm caller and derived-output helper is incomplete. |

The original byte-switch helper is reused unchanged; inline table bytes in the
coefficient helper are marked as data in the export. Common arithmetic bodies
and unselected calculation callees are not newly analyzed.

## Concrete shared-state coupling

At `83f7ea`, the driver calls the existing clear boundary with R0=`20dbe8` and
R1=`15c` hex. This is end-exclusive `20dd44` and includes all three outer XYZ
sum fields `20dd38`, `20dd3c`, `20dd40` and the vector workspace/index preceding
them. The tail compares its incremented sample count against a stored reference
timestamp and requests this clear at a difference of80.

Two actual reset-tail boundary cases establish the passed range and79/80
threshold. They stop before the ROM body; no new ROM behavior is claimed. Thus
the driver shares reset ownership with vector workspace, beyond merely having
several output getters. A blanket noop/removal of the driver requires preserving
that reset contract or closing its retained ownership. This does not prove that
the narrower calculation functions can never be isolated.

## Runnable checks

```sh
/usr/bin/python3.13 analysis/r11c-1304-stock/step-removal-review/step-delta-slice/check_delta.py
```

PASS: three actual emitter paths (no emission, first accepted batch, steady
accepted batch), plus two actual driver-reset tail cases. The source's step
delta writes, step-progress effects, sole direct emitter caller, saved registers,
SP and stack redzones are checked. Vector fields and pending bytes1/2 remain
unchanged in the local emitter cases.

Inputs/RAM are synthetic. The local emitter tests record calls to `83eb20` and
`83f8e8` using explicit no-side-effect/supplied-return substitutes. Consequently,
the local unchanged-vector observation is **not** full callee or whole algorithm
independence proof. Reset-tail cases record the clear-call arguments without
executing the body. No sensor, producer, ROM or hardware operation occurs.

## Precise remaining gap

Inspect the algorithm body at `83f240` (sole direct caller of the actual emitter),
the related acceptance body `83f0e8`, and derived-output helper `83f8e8`, then
establish which returns/state fields the preserved driver and other consumers
need. These are concrete source edges, not a broad vendor search. No accepted
entry/return/data/whole-range closure for a larger step-only calculation exists
yet. Other output byte semantics remain unknown; sleep labels are not guessed.
No new tiny accumulator stub is proposed; the earlier isolated28-byte proposal
is unchanged. `flash_ready=false`.
