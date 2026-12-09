# Corrected staged integration: independent review

No new finding in the bounded corrected RESTORE review. Exact object:
`16307e88e2d6d716d4612d4c3df38e202f1b87d6d2e91d5b34d4254a3b85a4fd`.
Exact bridge source:
`80e14fdf3e39ba676fa09f2465a2debcab53c1a5de39f9330e77fa7d4e930d78`.
All subject/source/flag hashes were verified before freezing this snapshot.

## Focused behavior proof

`check_focused.py` compiles one hot-layout/private-store/queue variant with
ASan/UBSan, using the actual staged core, coordinator and bridge. It reuses the
existing declared host model/submission interfaces. The old regression entry is
compiled as a fixture dependency but **not executed**. Seventy focused checks pass:

- SHOW then failed RESTORE makes one attempt; the actual same-command postlude,
  cached duplicate ACK path, tick and preemption do not repeat it.
- Malformed and unrelated future commands do not retry. A fresh matching command
  can retry; a subsequent successful retry uses the updated normal frame, then
  duplicate/cached/tick paths do not resubmit.
- Each new lease gets its own first expiry/cleanup attempt. Failure latches it
  across subsequent ticks. Display generation changes invalidate old work.
- Source epoch cleanup cancels the old phase and clears the epoch-local attempt
  stamp. A queued old-epoch command cannot query the current model, submit or ACK.

The 4-byte `restore_attempted_session` stamp is set before invoking the backend.
The stamp is reset when model admission moves to a new epoch. Same-epoch display
invalidation preserves the session high-water rule; a later new lease has its own
session and first cleanup attempt. The common staged command/cache/source guards
are retained, not replaced by the bridge. No native identity or lifecycle
workflow was investigated or executed in this source-only review.

Run:

```
/usr/bin/python3.13 analysis/r11c-1304-stock/image-layout/fit-review/placement-coordinator/staged-16307/check_focused.py
```

`focused-review.json` pins the actual subject and compiled fixture sources. The
source owner's six sanitizer variants and231 M0 cases are preserved in
`checks.json`; they were not rerun wholesale by this reviewer. None of these tests
supplies a production peripheral implementation or physical-display proof.

## Measured space and strict refusal

Immutable flash is14787 bytes: +734 versus pure bb6a and +1368 versus canonical64e.
The source reservation is44 bytes at20eb38..20eb64, leaving156 private bytes by
the recorded ledger. The only writable ELF allocation is still the600-byte event
queue; no unknown backend resource allocation is hidden in that ledger.

The existing approved raw budget is14368 bytes (11828 append +2540 reclaimed).
This object therefore exceeds even the maximum raw allowance by **419 bytes
before either backend body**. Relative to the chosen pure-bb6a map's300-byte
headroom, the source addition is434 bytes short. That comparison is not a final
staged placement. The current fixed assignment also puts118-byte exit_mode into
its old116-byte hole; no further packing/optimization was attempted in this review.

Strict linking with the unchanged isolated all-range layout correctly refuses
`runtime_placement_model` and `runtime_placement_submit`. Both remain genuinely
undefined. No stub, guessed native address, ignored-symbol flag, executable ELF
or OTA was produced. `fit.json` preserves the exact refusal and source-object
measurement; `check_staged_16307_fit.py` replays this frozen input independently
of later upstream variants.

## Remaining release limits

The native BLE command/source adapter, subscription publisher and serialized
application/lifecycle/completion installation remain unqualified. The display
ports require authoritative all-writer normal-model ownership and a bounded
whole-packet backend; existing void FIFO submission is not that implementation
or a visible-completion acknowledgment. Installed stock12 whole-image commit,
loader-copy/bank behavior and custom-application boot compatibility remain
unqualified. These source fixtures do not close those contracts.

Canonical runtime/prepare/packing selection is unchanged. No approved asset,
OTA, live probe or flash action. `flash_ready=false`.
