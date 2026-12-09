# Guarded UART notification source provider

The actual source provider is implemented and tested. **Its live metadata
producer is not installed or qualified.** Resolving the `runtime_notify` symbol
with these files does not close that activation gate or make notifications work
on hardware. No production source, callback table or package was changed here.

`notify_binding.c` defines the existing void `runtime_notify(packet16)` through
`pwn_uart_notify_try`, which returns native immediate acceptance0/1. It uses the
qualified copied GATT send ABI with current connection, exact stock UART service,
attribute4,length16,type1. It sends at most once and introduces no private queue
or retries. Input lifetime ends after the synchronous native copy/return; send
acceptance is not delivery. Existing `GATT-SEND.md` is the native copy proof.

Readiness requires the ready private provider, aligned8B UART metadata, matching
nonzero current epoch/connection/service, exact notify enable1/reserved0 and native
link2. Metadata lives at already-reserved20ead4..20eadc. Ready-cookie checks are
independent of keyboard allocation, so degraded-state/status/claim/error ACKs can
work without keyboard RAM. These are transport gates; existing runtime command
authorization/ownership checks remain the caller's responsibility and are unchanged.

`pwn_uart_notify_observe(source_epoch,conn,service,index,bits)` consumes an
**explicit, already-qualified producer token**, not one inferred at a late native
callback. It calls the existing supplied-token metadata update API. Wrong/stale
source, wrong connection/service/index, invalid current state and bad context
preserve newer metadata. Only UART CCCD index5,bits1 enables; bits0/2/3 disable.
Epoch changes automatically make a previously enabled snapshot unusable.

Both paths reject exceptions through the actual architectural IPSR check, and
refuse pre-masked IRQ contexts while restoring the caller's PRIMASK exactly.
Metadata snapshot/update is protected by the existing saved-mask ports. The native
GATT call occurs after IRQ restoration, with a second epoch/connection/service/
link check. Neither that recheck nor IPSR0 proves APP-task identity or prevents
all changes after the final check: callers/publishers must be APP-serialized and
keep live ownership/subscription valid through native copy. This precondition
remains part of producer installation, not a discovered native scheduling fact.

The only added native byte binding is209be7, already justified by stock17 UART
registration82d806 and direct sender82defc. `stock17_notify_backend.c` supplies
that read and IPSR check. No synchronous CCCD getter was invented or searched
again. Bonded-device CCCD storage, static table values and send acceptance are
not substituted for a live subscription.

## Validation and adoption

Run `/usr/bin/python3.13 check_notify_binding.py`. Host ASan/UBSan tests and26
compiled-M0 cases pass. The latter execute the real compiled provider, original
private-store readiness/boot-span gate, metadata updater, live APP byte getters,
event-queue epoch getter and architectural IRQ ports. Cases include real void
entry, allocation-independent ready state, stale/wrong source, actual enable and
disable writes, changed epoch/connection, invalid services, disabled/dirty
subscription, native rejection, no retry, source lifetime and saved-register/SP/
PRIMASK preservation.

Native83c0d2 is an explicit test boundary: its six arguments and caller bytes are
recorded/copied; controlled return0/1/2 is supplied. This suite adds compiled
provider routing proof, not another native downstream-copy or remote-delivery
claim. The earlier qualified native send fixtures remain authoritative there.
The host's fixed-address metadata port is renamed only in its fixture and mapped
to a safe local state; the M0 fixture uses the unchanged real port at20ead4.

Production source inputs, all compiled with existing target flags plus
`-DPWNRING_SELECT_STOCK17_GATT_ABI`:

- `notify_binding.c` and `stock17_notify_backend.c` in this directory.
- Existing `display-transport-port/uart_notify_state.c` and its header, unchanged.

Retain `runtime_notify` and **`pwn_uart_notify_observe`** as production roots;
`pwn_uart_notify_try` is used by the wrapper and required by the FINAL fixture.
No callback registration is supplied. `check_notify(run,linker,objects,temp,root,
definitions=())` in the checker accepts the FINAL preferred object for runtime's
regression pass. Definitions, when used by that fixture, are only existing
unrelated test sentinels; they cannot qualify missing hardware ports.

The isolated GC partial object costs514 raw flash bytes after the same
cantunwind-only discard, with225 audited M0 instructions and **zero new RAM**
beyond the already-reserved8B UART metadata. Its only unresolved symbols are
already-selected runtime connection/epoch/link/private-provider/IRQ/send ports;
no new compiler helper appears. This cost is not a final combined fit result.
Exact source hashes, flags, audits and26 case receipts are in
`notify-binding-checks.json`; compile commands are in `commands.json`.

## Remaining activation gap

An independently qualified, token-carrying live UART subscription publisher must
invoke `pwn_uart_notify_observe` on the serialized APP path and preserve original
callback ownership/forwarding. The documented native CCCD callback has four
arguments and supplies no epoch. Reading `runtime_current_epoch()` at that late
callback and passing it as `source_epoch` would fabricate freshness; it is not a
valid installation. No such adapter is implemented by this task, and no native
lifecycle/authentication tracing is resumed to manufacture one.

The cold8B metadata remains disabled until that real publisher supplies an enable.
Keep activation incomplete and do not treat a complete link as feature readiness.
The existing820B reclaim contract is untouched and remains the sole approved
offline reclaimed region. No device/ROM operations, image/flash approval or payload
execution occurred. Full production regressions, installation and physical
delivery remain untested. `flash_ready=false`.
