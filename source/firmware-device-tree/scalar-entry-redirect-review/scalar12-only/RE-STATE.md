# Isolated scalar12-only size variant

`scalar12.S` keeps only real `pwn_cfg_scalar12_write`: begin, unconditional native
`STRB [20dbc0+12]`, commit on acquired writer, then exact native return. Scalar0,
its selector branch and its return-CMP path are absent. Incoming flags are always
restored; R0 remains full32 input, R1 returns `20dbc0`, and R2–R12/LR/SP are
preserved. Failure still performs the original byte write and leaves tracking
unavailable; there is no implicit boot initialization or fake status result.

The frozen104B two-scalar prototype/checkpoint is unchanged. This is a separate
source/object option, not a modification or production selection of that module.

## Measured resources

| Piece | Bytes |
| --- | ---: |
| scalar12-only wrapper, including literals/alignment | **80** |
| Single veneer, retained from the existing dead-R1 source | **8** |
| Single entry branch | 2 |
| Frozen revision core, all five APIs after unwind discard | 252 |
| Isolated linked diagnostic total | 342 |

The scalar slice is34 bytes smaller than the previous two-scalar diagnostic
(24 wrapper bytes,8 veneer bytes,2 entry bytes). This is **not** integrated fit
or savings for future bulk/defaults adapters, which are not implemented here.
The scalar0 entry and veneer are discarded from the temporary link; they are
not installed or silently retained in this measurement.

Wrapper saves28 bytes plus4 forR12, aligns SP to8, and reserves its private8-byte
writer. Its own frame is40 bytes for incomingSP modulo8=0,44 for modulo8=4.
Frozen begin/commit frames are28/16 bytes, yielding **72 bytes maximum total
stack**, both statically bounded and observed (previous prototype76). This
excludes the caller/hardware exception frame; actual hook stack budget remains
unqualified. Revision state remains8 **unallocated** bytes.

## R6 removal and exact native verification

No wrapper instruction reads or writes R6. Both frozen core callees preserve it
under their existing callee-saved qualification; their actual push/pop save and
restore R6. The new32 full native comparisons also vary incomingR6 across0,
`12345678`, `80000000`, `ffffffff` and compare it with original execution.
R5 remains the preserved input carrier; no broader register refactor was made.

```sh
/usr/bin/python3.13 analysis/r11c-1304-stock/scalar-entry-redirect-review/scalar12-only/check_scalar12.py
```

PASS:32 actual M0 wrapper cases,64 original/redirect comparison executions.
The checker reuses the frozen `Machine` and static stack audit. Inputs include
`100`, negative/full32 values, four flag patterns, PRIMASK0/1, SP0/4 modulo8,
ready/outer-writer/uninitialized/sticky-failure states, private writer handles
and canaries. Successful tracking is busy at the native store; outer ticket1
remains held after the wrapper commits ticket2, then its real commit succeeds.
Failure paths still store and preserve native observables. All R0–R12/LR/SP/
NZCV/config outputs match original scalar12. The unselected build is rejected.

The reused8B veneer is conditionally at `83a84c`, reached from `83ae1e` by
`15e5`, with literal at `83a850`. It passes onlyR0; incomingR1 is dead and the
wrapper ignores it. The name helper still occupies CALLBACK_F, so no slot is
available/allocated now. Source and dependency hashes are in `checks.json`.

`build/scalar12-and-core.o` has exactly one undefined production symbol,
`UNBOUND_pwn_cfg_revision_state`, and no writable allocation. RAM, state binding,
boot API calls and linked code addresses in the check are explicitly synthetic;
no native boot ordering/context, production hook, allocator, map, packing,
firmware image or device action is supplied. The historical core command-log
mismatch is recorded separately, with source/check/object pins unchanged.
`flash_ready=false`.
