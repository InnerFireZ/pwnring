# DLPS callback ordering/context: useful SDK contract, remaining exclusion gap

The supplied SDK explicitly documents that **OS scheduling and interrupts are off
inside DLPS enter callbacks**. It documents admission checks in the idle task and
that any false inquiry callback vetoes DLPS. It does **not** document that the
admission callback shares the enter exclusion, nor that returning true reserves
the UART/pads until entry. These distinctions leave the check-to-pad race open.

Exactly three public source/document checks were performed:

| Check | Established SDK contract | Limit |
| --- | --- | --- |
| Public APIs, `dlps.h:52–71,199–230`, `rtl876x_io_dlps.h:65–97` | Boolean inquiry is registered at CHECK; IO enter/exit callbacks are separately registered; user pointers depend on compile-time switches | Header does not give masking, scheduler, traversal, or rollback guarantees. The registration wrapper returns true after forwarding; that return is not independent evidence of runtime installation. |
| DLPS User Guide §§2.1,2.3,6.2,6.3 | Checks occur in idle; any false vetoes; platform store/entry follows permission. Enter callback runs with OS scheduling/interrupts off; lengthy work/OS API use discouraged | No explicit inquiry exclusion or atomic check-to-enter interval; no per-callback order/all-callback traversal or undo notification guarantee |
| Public IO DLPS source and UART sample | IO enter is registered at STORE; IO exit at PEND. User-enter follows CPU/Pinmux save. Enabled UART restore precedes user-exit. UART sample keeps a pure boolean inquiry separate from pad callbacks | These describe this supplied source/configuration, not the opaque current-ring consumer of its escaped pointers |

The key guide statements are at printed pages8 (idle/all checks),9–10 (entry
sequence),21 (false inquiry veto), and22 (enter exclusion). Exact limited text is
saved in [guide-excerpts.txt](guide-excerpts.txt); public source excerpts are in
[source-excerpts.txt](source-excerpts.txt). The source's restore warning comment
also says interrupts are masked during the store/restore flow. No implementation
of the opaque platform dispatcher was inspected or executed.

Usable consequence: under the documented SDK contract, a **read-only TX-active
predicate returning false** requests a platform-sleep veto without acquiring a
lock or changing pad state in that predicate. The UART reference sample follows
this pattern: `io_uart_dlps_check()` only returns its allowed flag, while separate
enter/exit functions switch pads. This is a pattern/contract, not a new provider
or proof that its particular flag is suitable for the current ring.

A true result is permission only. A different inquiry may still return false;
the supplied contract offers no paired rollback callback for side effects of a
previously successful inquiry. Therefore acquiring a persistent ownership lock
inside the true-returning predicate cannot rely on an eventual enter/exit callback
to release it. Conversely, a busy false result does not promise absence of all
system side effects: §2.1 explicitly permits the BT module to sleep while the
platform remains active. No global no-side-effects guarantee is inferred.

The documented enter critical context supplies a useful constraint on pad hooks,
but it does not prove interrupt exclusion begins before admission or covers the
gap after it. “Other tasks blocked/suspended” and “no ISR occurs” as entry
conditions are not statements that the scheduler/interrupt mask is already held
around every check. The guide's OS-API/time-cost warning also prevents treating an
enter hook as an ordinary APP queue/polling sender.

Conditions matter: the reference UART setup is under `DLPS_EN`; user callbacks
are gated by `USE_USER_DEFINE_DLPS_ENTER_CB` and `USE_USER_DEFINE_DLPS_EXIT_CB`;
peripheral save/restore depends on individual `USE_*_DLPS` macros. No current-ring
values or actual dispatcher conformance are inferred from these examples.

The completed application resource review proved its aggregate returns false on
a false slot3 and that display's existing predicate always returns true. It also
found separate escapes for inquiry/enter/exit. This SDK pass does not close that
review's missing consumer/result-handling/check-to-transition conformance. A real
TX/pad arbiter still needs a qualified ownership transition protocol; neither the
SDK veto alone nor replacing the constant-true display leaf establishes it.

[evidence.json](evidence.json) pins all public source/documents and the reused
resource-review receipt. Guide SHA-256:
`435afbece458963d9c400fd68f13b2c72a428245ddebfc9d9e492bf5c4fc0153`.
Pins and required extracted statements were checked. No unchanged native/runtime
tests were repeated for this documentation-only result. No provider/driver,
canonical edit, ROM body analysis/execution, live/device operation, or native
auth/lifecycle work. `flash_ready=false`.
