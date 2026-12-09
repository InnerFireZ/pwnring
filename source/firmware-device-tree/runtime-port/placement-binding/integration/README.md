# Staged operation9 runtime integration

This candidate implements the missing application plumbing around the tested
placement coordinator. It does not implement a working native display/transport
or install operation9 on the ring. Canonical64e, its195 pinned inputs and prepare.py
remain unchanged. No firmware approval, device operation or native tracing.

Reproduce with `/usr/bin/python3.13 analysis/r11c-1304-stock/runtime-port/placement-binding/integration/check_staged.py`.

All six original runtime regression variants pass unchanged: default and target
layouts, each with direct fixture queue, real queue and real private provider.
Each also passes231 new ASan/UBSan command/ordering assertions. The same231 checks
pass with the actual compiled M0 staged core, bridge and fixed tail address.
Standard C/mathematics helpers and the declared peripheral fixture are explicit
test boundaries. No native authentication/lifecycle or hardware executes.

## Implemented source behavior

`hid_runtime_staged.c` is an alternate copy of the real core. Exact transformations
are recorded in source-transform.json. guard-preservation.json verifies the
common ACK, header/checksum/token/cache/owner, peer/producers, entire dispatch body
and UART/OTA entry blocks remain byte-identical; only the internal dispatch name
and new postlude surround that body. The canonical headers and state sizes stay
unchanged.

The copy admits operation9's12-byte used portion, leaving reserved12..14 strict,
then invokes the actual coordinator through the original owner/source checks.
The existing request cache handles exact retries; a distinct token renews the
same live placement session without another display submission. Operation0 and
all existing result/status/ACK fields retain their meanings. ACK0 is request
accepted only, never physical confirmation.

Fresh APP dispatches poll the lease. Stale events cannot trigger new maintenance
context lookups. A failed SHOW stays pending and cannot retry from the same
command postlude, cached retry or timer tick; a fresh validated command may retry.
Expiry and cancellation request current-normal restoration only through the
unbound backend. A first restoration attempt is marked before invoking the
backend, including a failed/partial attempt. That session cannot retry through
the command postlude, cached command, later tick or repeated cleanup. Only a
fresh validated command with the matching verb and session may retry while
eligible. Invalid/stale commands and unrelated future tombstones cannot unlock
it. A different new lease still receives its own first expiry/cleanup attempt.
The explicit4-byte attempt stamp resets only with a genuine newer source epoch;
no state is hidden in padding and no backend recovery/quarantine is assumed. Generation changes or an unknown model cancel/invalidate the
lease. No cached blank or LCD snapshot is substituted.

BEGIN/ENTER/CANCEL/EXIT attempts preempt after the common owner/availability
checks and before their side effects. Epoch invalidation, fault cleanup and
physical actions also terminate placement. Legacy render and forwarded stock
button paths invalidate before fallback. The backend must genuinely observe
every other native display owner; these partial source boundaries do not claim
that coverage.

## Target storage and ABI

`placement_bridge.c` uses44 bytes at20eb38..20eb64: the36-byte coordinator, a
4-byte authoritative display-owner generation and a4-byte restore-attempt session
latch. Access requires the original
ready private anchor, the same committed runtime state and operational status.
The selected source guard is PWNRING_SELECT_STOCK17_PLACEMENT_STAGED_ABI. Host
tests explicitly substitute only storage through PWNRING_PLACEMENT_HOST_FIXTURE;
compiled M0 tests use the actual fixed-tail branch with synthetic provider data.
Dirty/unready, non-operational and impostor-state refusals preserve storage.

Compile assertions retain runtime2108/prefix2124 and tail bounds. The queue stays
600 bytes at20e87c. No writable ELF allocation is added. Total reserved use would
be2868/3024, leaving156 bytes; this is not a canonical allocation or promotion.

## Honest unresolved implementations

The actual candidate imports exactly two new ports, with no fallback bodies or
linker-success substitutions:

- `runtime_placement_model(epoch, frame16, &generation)`: returns1 only for an
  authoritative current normal model and nonzero display-owner generation in the
  supplied epoch. It must observe all relevant native/app writers and stock owner
  changes. A previously cached app frame is insufficient. This generation is a
  display-arbitration stamp, not a substitute for BLE source identity or auth.
- `runtime_placement_submit(epoch, generation, frame16)`: bounded whole-packet
  submission under the same still-current ownership. Exactly1 records local
  submission; any other value reports failure and leaves pending state. Partial
  failure requires a genuine all-TX quarantine policy. Neither return proves
  physical glyphs, brightness, restoration or controller acknowledgment.

Only the test harness supplies controlled implementations, clearly separated
from the candidate. A strict executable/release must reject these unresolved
ports. No guessed UART driver, timeout, pre-APP clock, arbitration owner or
completion was implemented.

The frozen relocatable candidate is build/placement-staged-candidate.o,
SHA25616307e88e2d6d716d4612d4c3df38e202f1b87d6d2e91d5b34d4254a3b85a4fd.
It contains14787 raw flash bytes,1368 above64e, and6539 audited M0 instructions.
All27 preferred roots and both staging exports remain. Its two UNBOUND ports are
part of the receipt, not an executable-fit success. Packing review is separate.

Still required for working firmware: both genuine model/submit implementations
and their source/context/whole-writer contracts; actual fit with those bodies;
native UART command/subscription publishers with correct origins/serialization;
the previously unqualified lifecycle/stack-ready/pair-completion sources; loader
transition and real end-to-end verification. Passing source fixtures does not
close these missing implementations. `flash_ready=false`.

The original cf6c artifact/checks are retained under history/. Its independent
review witness proved repeated backend calls after failed RESTORE, not physical
frame duplication. The231-check suite includes that witness through the real
command/cache/postlude path, failure on automatic expiry/cleanup, and explicit
matching retry with a current normal model.
