# Independent configuration-revision review

What this change does: the isolated core withholds stable-read generations while
one or more tracked writers are active. Distinct private tickets permit writers
to finish out of order without a delayed duplicate finishing another writer.

**No must-fix implementation defect was found under the required caller
contracts.** This is a source/core review, not approval of native adapters,
configuration ownership, a display backend or firmware installation.

Exactly three focused checks were used; no unchanged firmware suite ran:

| Check | Concrete evidence |
| --- | --- |
| Overlap/order/stale tickets | Real core under ASan/UBSan, all24 completion permutations of four overlapping writers for priorPRIMASK0 and1. Reads remain unavailable until the last commit. Duplicate and prior-batch handles cannot finish a newer writer. |
| Early publication and validation point | FutureG matches the eventual committedG but cannot legitimize an earlier mixed-field snapshot. A modeled pending IRQ can complete another writer after `read_valid` samples state and before it returns: the call correctly returns true for its earlier linearization point; a subsequent validation rejects. |
| IRQ/compiler ordering | Reviewed exact source memory clobbers and existing M0 object411e2576…c7b9. Four protected operations savePRIMASK/mask/restore it; `read_valid` calls the protected read. All three output writer-handle stores occur after mask restoration, requiring private storage. Existing author M0 access/ABI evidence was read, not rerun. |

The independent executable passes **1551 sanitizer assertions** across those48
completion permutations and the publication/validation witnesses. Pending IRQs
are a declared host model calling the real core, not actual ring IRQ delivery.
The tests do not execute native setters or make hardware memory-order claims.

Required caller contracts are concrete:

- **Privileged execution.** PRIMASK save/disable/restore is an exclusion mechanism
  only in supported privileged maskable contexts. Ordinary APP/timer identity
  alone is insufficient if threadnPRIV is set. Current native hook privilege and
  contexts remain unproved; this review does not establish them. NMI/HardFault,
  DMA and external mutation are outside the exclusion contract.
- **Private valid storage and real initialization.** Aligned8B state, disjoint8B
  writer handles per live invocation and4B read handles. Handles are fully
  available after begin returns, not a shared asynchronous publication location.
  Only genuine cold boot may supply the all-zero state/init. No target storage
  or boot hook was allocated/installed by this review.
- **Whole writer coverage.** Every actual mutation must be bracketed from before
  its first change to after its final change/call. Overlapping/nested writers
  join a batch. Its budget is16 **issued total** tickets until quiescence,
  including completed nested tickets, not16 simultaneous writers. Native
  passthrough continues if tracking fails; custom reads then remain ineligible.
- **Intent is not a snapshot.** A queued futureG is a publication intent. The
  consumer must obtain a fresh committed read after the entire batch completes,
  compare its generation to the intent, copy actual model/configuration data,
  then validate. A frame constructed before commit cannot become coherent just
  because the future number later matches. This matters for the already
  documented orientation notification before final bulk-schedule writes.
- **Point-in-time validity is not a handoff lock.** `read_valid` can return true
  even after a later writer has run between its protected sample and return.
  That is correct under the documented linearization contract. Native
  publication/display admission needs its own synchronized ownership/token
  handoff; the core neither holds exclusion after return nor supplies a bounded
  submit/model provider.

Compiler `memory` clobbers bound reordering across the inline PRIMASK assembly.
They are not a claim of synchronization with DMA or nonparticipating writers.
All effective source writers, actual privilege, native callback ordering,
point-to-publication handoff and recovery from sticky tracking failure remain
adapter/integration responsibilities. The current core does not silently solve
those missing contracts and is not counted as a backend.

One evidence-only note: before this review, `commands.json` no longer matched its
checkpoint hash. Every other pinned author input—C/header/test/checker/receipt/
RE-STATE/object—matched exactly. The changed command log is not consumed by the
core or checker. Its expected/current hashes are explicitly recorded in our
receipt and the author was notified; no author file was edited. All current
author inputs were pinned before/after our work and remain unchanged.
Root subsequently confirmed that its own rerun of `check_revision.py` regenerated
the temporary build paths in that log. The frozen author checkpoint is preserved;
we do not recreate old temporary paths or silently update its expected hash.
This is not a claim that all author artifact hashes match the frozen checkpoint.

Run the bounded review:

```sh
/usr/bin/python3.13 analysis/r11c-1304-stock/runtime-port/config-revision-review/check_review.py
```

[checks.json](checks.json) pins the review fixture/checker, all exact author
inputs, host command/result and inspected compiled operations. No new target
link, packing attempt, RAM allocation, native body/ROM/device work, canonical edit
or provider code. All195 canonical inputs match. Verdict: isolated core semantics
look correct under the stated caller contracts; native integration remains open.
`flash_ready=false`.
