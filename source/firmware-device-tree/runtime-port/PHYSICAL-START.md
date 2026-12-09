# Physical press-start continuation — 25 November 2026

Offline continuation of the runtime handoff. The preferred production preparation
object remains byte-for-byte unchanged: SHA256
`dc6853c59d725c3614d64c2e3c2f0e780fa97104b4513a0f51924c7587049688`.
It still has14 unresolved ports and11653 nominal flash bytes. No phone action,
production binding, boot hook, patch image, or activation. `flash_ready=false`.

## New instruction-backed facts

All addresses below belong ONLY to the pinned stock17 reference, SHA256
`2d0f480efde36a17bdd1896020fff2a4f2b3105da72077b1d0b9664a29aaf1c2`.
They are not current stock12 or old-ring hook addresses.

- Native press routine83b514 checks83ae18==1 and83ae62==0. Accepted calls store
  type1 at208595 and down1 at208594, then request timer829c90 with
  `(handle**,83b49b,250,0)`. They do **not** reset the count byte208596 or capture
  any timestamp. The accepted-press stores are83b52a/83b52c. An aligned direct-BL
  scan of the reference finds caller83b588 in the GPIO9 path83b53c; this does not
  establish all indirect entry points or actual interrupt delivery/context.
- Native release routine83b470 clears only down208594. The GPIO9 opposite-level
  path independently clears the same byte at83b5a8. Neither clear resets count.
- Native poll83b49a increments the byte count while down, restarts its250ms timer,
  and reaches physical BL83b4dc with cause12 at count7 or cause13 at count19.
  The count wraps255->0. These are sample thresholds, not elapsed-time proof.
- When a poll actually observes release, it clears down/type/count. If release
  and accepted re-press occur before that poll, count survives the new press:
  starting at count6, release->press->poll produces cause12 immediately on the
  first post-press poll. Release->poll->press->poll instead ends at count1.
  These are controlled native-instruction sequences with timer/GPIO eligibility
  modeled, not a demonstrated physical glitch or a measured hardware cadence.

## Verification

Run `/usr/bin/python3.13 analysis/r11c-1304-stock/runtime-port/physical_start_check.py`.
`physical-start-checks.json` records9 passing cases: both eligibility refusals,
accepted press, count7/count19, release-only, release/re-press before/after a poll,
and count wrap. Actual press/release/poll instructions execute unchanged in
Unicorn, with input state neighbors, SP, callee-saved registers and a stack
redzone checked. ROM timer, eligibility queries, screen query and downstream
stock actions are explicit substitutes. Original firmware bytes remain unchanged.

## Consequence and next gate

Do not synthesize `started_ms` at BL83b4dc or infer press start from the count.
A future physical producer must retain the qualified accepted edge's timestamp
in the same verified runtime clock domain before asynchronous work, without
relabeling an older held press. A duration-dependent confirmation also needs
elapsed-time qualification; cause12 alone supplies no such proof under the
release/re-press sequence. Stock forwarding and original ownership remain gates.

Next: qualify83ae18/83ae62, actual GPIO edge/ISR ordering, timer reset/liveness,
and the monotonic clock source. Clock/frequency/timer bindings stay unbound.
This continuation does not modify the prior source/object receipt or repeat its
already-passing suites; the new fixture/report are separate evidence.
