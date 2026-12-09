# Bounded polling plus TX quarantine: three source facts

This alternative removes the previous design's deliberate20ms pause between
the16-byte batch and2-byte tail during healthy operation. Quarantining all TX
after a partial failure also avoids inventing packet restart or recovery. Those
are useful conditional properties, not a qualified current-ring installation.
No driver, timeout value, loop budget, native execution or device operation was
added by this review.

1. **Custom display submission does not currently enforce the required context.**
   stock17_nonradio.c's runtime_display only checks frame!=NULL and length==16,
   then calls83af73. It has no APP-ready, IPSR, PRIMASK or sole-writer guard.
   The saved native entry has other native callers too. Replacing just the
   source wrapper cannot establish an all-writer quarantine; redirecting the
   common native entry requires those callers' context and output contracts.

2. **The existing clock is real, but its legal starting point is explicit.**
   stock17_clock.c and UPTIME-BINDINGS.md qualify public OS milliseconds after
   scheduler start, at observed10ms resolution. hid_runtime.c starts its runtime
   timer and reads that clock from the first real APP dispatch. Registration
   deliberately performs no pre-scheduler clock read. Its operational flag is
   also conditional on private runtime/timer success, not a global proof of the
   native display caller's context. There is no supplied pre-APP clock contract
   allowing the replacement to impose a time bound on an early native draw.

3. **Global owner/quarantine coverage is still unproved.**
   The bounded entry/reference review proves the observed common display path,
   not all producer contexts or UART0 resource ownership. The display worker's
   separate map classifies additional UART0 references, but IRQ installation
   preserves a preexisting nondefault handler, so a default flash vector does
   not establish the actual sole owner. This review does not follow more native
   functions or assume that another writer obeys a quarantine bit.

The exact remaining fact is whether every current native TX producer is both
under the same owned arbiter and legally post-APP/unmasked, or whether a genuine
separate early/context-specific output contract is needed. The inspected inputs
do not establish that fact. Refusing all unknown-context/early draws changes the
existing stock output contract; falling back to the old sender restores its
unbounded/independent behavior. Neither can be silently claimed to solve it.

Therefore the supplied source supports a **conditional APP-only design**, not
installation of an all-native fail-closed owner. A timeout and partial-frame
quarantine can report failure/unknown physical state once ownership/context are
qualified. They cannot establish completed physical restoration or justify
recovery/retry. Canonical64e and prepare.py are unchanged. `flash_ready=false`.
