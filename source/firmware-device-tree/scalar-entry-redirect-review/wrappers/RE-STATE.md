# Real isolated scalar mutation wrappers

`scalar_wrappers.S` implements exactly two wrappers:
`pwn_cfg_scalar0_write` and `pwn_cfg_scalar12_write`. They call the frozen
configuration revision core, perform the actual original byte store, and commit
only a successfully acquired writer. They are not inert/provider-success stubs.
Neither tracking initialization nor failure suppresses the original store.

**Not integrated:** state symbol `UNBOUND_pwn_cfg_revision_state` remains the
only undefined symbol in `build/wrappers-and-core.o`. No state, code slot or
native hook is allocated. Genuine boot initialization/ordering, actual source
hook contexts, normal-model/consumer integration and release gates are separate.
The existing16B veneer slot is still occupied by the104B name helper.

## Exact wrapper behavior

Both receive full32-bit R0, ignore incomingR1 and preserve the native return ABI:

| Wrapper | Original write | Return observables |
| --- | --- | --- |
| scalar0 | Low8 of input at `20dbc0` | Full32 R0 unchanged; R1=`20dbc0`; NZCV from `CMP originalR0,#0`. |
| scalar12 | Low8 at `20dbcc` | Full32 R0 unchanged; R1=`20dbc0`; incoming NZCV restored. |

R2–R12, LR and SP are restored. APSR is captured before flag-changing code;
R12 has an explicit saved slot. Each invocation owns its private8-byte writer
on its own stack. The group shares one local tail; both exports remain distinct.

The sequence is `begin -> unconditional STRB -> commit-if-begin-succeeded`.
Core success/failure returns are never substituted for native R0. A failed
begin produces a zero writer and skips commit; an uninitialized or sticky-failed
state remains ineligible for custom reads. No reset, implicit boot initialization
or fake applied/publication result is supplied. Original configuration writes
are direct, not opaque calls, and execute after core restores the entry PRIMASK.
An entry with PRIMASK1 stays masked; the wrapper does not unmask its caller.

## Stack and exact M0 code

The wrappers save32 bytes plus4 forR12, align SP down to8, and reserve8 bytes
for the private writer. Incoming SP modulo8 of0 or4 is supported; every C-core
call has8-byte aligned SP. R4 retains the pre-alignment frame anchor for exact
restoration. Maximum wrapper-owned frame is48 bytes (44 for incomingSP mod8=4).

The actual frozen `write_begin` frame is28 bytes; `write_commit` is16. Maximum
whole wrapper/core depth is **76 bytes**, both statically bounded and observed.
Actual caller stack budget must still accommodate that bound before adoption.

| Piece | Measured allocated bytes |
| --- | ---: |
| Both wrappers, `.text.pwn_cfg_scalar_wrappers` including literals/padding | 104 |
| Frozen core, all five operations after unwind discard | 252 |
| Existing two entry branches +16B veneers | 20 |
| Isolated diagnostic total | 376 |

This is not a placement/fit result. The combined relocatable object counts396
allocated bytes because it retains40 frozen unwind bytes discarded by the
diagnostic link. No writable ELF allocation exists. Revision state is8 separate
unallocated bytes; the writer is8 private stack bytes per invocation.

The M0 audit checks v6S-M/Thumb1 instructions, exactly two wrapper exports, two
`R_ARM_THM_CALL` relocations to frozen begin/commit, and one `R_ARM_ABS32` state
relocation. The stock17 selection guard rejects an unselected build. No opaque
native/helper implementation is called under a wrapper-owned critical section.

## Focused actual-source verification

```sh
/usr/bin/python3.13 analysis/r11c-1304-stock/scalar-entry-redirect-review/wrappers/check_wrappers.py
```

PASS:64 real-wrapper cases,128 native original/redirect comparison executions.
Both actual original setters, the reused16B veneers, these real wrappers, and
the frozen actual M0 core execute. No replacement mutation-provider body or
native/ROM helper return is substituted.

Cases include input `100` (stores0 but full32 CMP is nonzero), negative/full32
values, four flag patterns, PRIMASK0/1 and SP0/4 modulo8. Ready, outer-writer,
uninitialized and sticky-exhausted states are covered. The outer writer receives
ticket1; the wrapper gets private ticket2, commits only its ticket and leaves
the outer writer busy until its real commit. Successful tracking is observed
busy at the native store. Failure cases still store and return the original ABI.
Every state access is observed under PRIMASK1; direct native stores see the
original entry mask, outside core-owned masking. Handle/state/caller-stack and
config canaries survive; all R0–R12/LR/SP/NZCV match original execution.

RAM, boot API calls and the temporary state binding `201000` are **synthetic**.
That address is not a production allocation. Temporary code at `880000` is also
fixture-only. The ELF is removed after testing; only unbound relocatable proof
objects remain. No genuine native boot, IRQ timing or physical behavior is proved.

## Source pin note

All frozen core source, header, test, checker, object and substantive result pins
match its checkpoint. Only the historical `commands.json` differs from that
checkpoint; `checks.json` records both expected and actual hashes explicitly.
It is a historical command log, not a substituted source/object qualification.
No core file or previous16B/24B mechanics proof was altered.

Build selection is `PWNRING_SELECT_STOCK17_SCALAR_CONFIG_ABI=1` on the qualified
CortexM0 Thumb target. Production still needs a real aligned state owner,
genuine cold-only initialization, qualified hooks and return ABI, helper
relocation, actual link/stack capacity and all normal release gates.
`production_state_unbound=true`, `state_allocation_performed=false`,
`flash_ready=false`. No firmware, packing, map, OTA, APK or device change occurred.
