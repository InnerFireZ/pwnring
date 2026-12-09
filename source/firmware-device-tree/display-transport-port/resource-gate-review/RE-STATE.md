# CURRENT — ordinary display resource admission

This bounded chunk examines three supplied current-stock17 application functions: `8307b4..8307c6`, `830832..830868`, and `83ae8e..83aeda`. The original image SHA256 is `2d0f480efde36a17bdd1896020fff2a4f2b3105da72077b1d0b9664a29aaf1c2`. No device operation, driver, canonical source change, or installation approval occurred. `flash_ready=false`.

The application contains a genuine callable aggregate veto at `830832`: after the opaque `827db8` query, it visits each registered operations table's index3 callback, skips null callbacks, and returns zero at the first false result. Query result4 also returns zero without calling predicates; otherwise all predicates admitting returns one. This is an admission result only: the function neither waits nor queues a deferred transition. The opaque query's implementation and meaning remain outside this chunk.

The actual display table at `845e6c` has five entries:

| Index | Thumb pointer | Observed role |
| --- | --- | --- |
| 0 | `83b32b` | Previously reviewed display/UART initialization |
| 1 | `83b2d5` | Previously reviewed software pad configuration |
| 2 | `83b2fb` | Previously reviewed pinmux pad restoration |
| 3 | `83b2cd` | Actual `MOVS R0,1; BX LR`: always admits |
| 4 | `83b2d1` | Actual `MOVS R0,0; BX LR`; other callback semantics unqualified |

The next module's table begins at `845e80`; those entries are not part of the display table. Thus display currently supplies **no TX-busy predicate**. Replacing the predicate alone would not establish that a caller honors its result or prevent a check-to-transition race.

`8307b4` appends the supplied table pointer to the registry at `20b9d8` and increments the count; registration itself calls no callback. The observed adjacent instructions `8308b8 -> 83b320` and `8308bc -> 8307c6` register the display before invoking the separate index0 initialization dispatcher. This proves local ordering, not the whole startup context or peripheral exclusivity.

The aggregate admission pointer escapes through literal `8269cc=830833`, loaded at `826948`. Separate pad-dispatch pointers escape through `8269d0=8307eb` loaded at `826952` and `8269d8=83080f` loaded at `826958`. No direct BL/B to aggregate admission was found in the supplied original; the fixed-address scan found only that pointer word. The external callback consumer, invocation context, check-to-pad ordering, result handling, and atomicity are **not proved**. No external/ROM dispatcher was followed. These exact escapes are the remaining ingress gap; direct-call counts cannot close it.

The configuration application at `83ae8e` reads record bytes in order `2,4,3,6,7,8,9,10`. It normalizes byte2 to a boolean and calls the unexamined setter `83ae10`; byte4 reaches the already reviewed brightness setter `83ae2a`; byte3 maps1 to0 and other values to1 for the already reviewed orientation setter `83adf8`. Byte6 becomes the flag at `20dbcd`; bytes7/8 and9/10 become minute values at `20dbce` and `20dbd0`. The only observed direct ingress is `82acac`; its upstream parser/transport/context is deferred. The config function itself contains no display packet submission or physical-completion indication. An orientation notification is modeled at the existing opaque `82c7c2` boundary and does not prove when a redraw occurs.

`check_resource_gate.py` passes nine focused native cases: one two-table registry append, six aggregate predicate/order/short-circuit cases, and two exact configuration-read/state cases. The native display true leaf and previously reviewed setters execute. Opaque `827db8`, `83ae10`, and `82c7c2` are explicit substitutions; synthetic predicates exercise aggregate behavior only. Guards reject pad/init/packet entry execution, unexpected low-address helpers, input mutation, or saved-register/stack damage. The receipt and instruction listing preserve exact function/source hashes. No unchanged writer/layout suites were repeated.

The next implementation prerequisite is an explicit contract for the consumer of the three callback pointers: an honored predicate result and protected transition sequencing, plus the independently open UART/IRQ/DMA/whole-frame ownership requirements. This chunk supplies a useful admission hook location, but does not qualify a busy veto, deferred submission, display backend, or physical completion. Stop here rather than treating an opaque dispatcher as an implementation contract.
