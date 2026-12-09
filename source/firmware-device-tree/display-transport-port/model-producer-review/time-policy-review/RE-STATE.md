# CURRENT — time policy gates event admission, not the displayed owner

The concrete `83b51e` gap is resolved for the reviewed native paths: the read-only schedule predicate controls admission to a250ms event-timer chain. A time-only change does **not** itself change the page, cancel measurement, stop the periodic renderer, blank a frame or emit a frame. Rejection returns without undoing an already-admitted chain. Later accepted event processing reaches the owner stores already mapped in the producer table.

Pinned original: current R11C stock17 SHA256 `2d0f480efde36a17bdd1896020fff2a4f2b3105da72077b1d0b9664a29aaf1c2`. Three selected functions: gate `83b514..83b53c`, existing predicate `83ae62..83ae8e`, immediate callback `83b49a..83b514`. Known menu/publisher bodies are reused unchanged. No core, hook, RAM, driver, canonical code, clock API, device or peripheral operation is added. `flash_ready=false`.

## Exact effects

`83b514` reads configuration byte0 through `83ae18` and requires exactly1. At `83b51e` it calls the existing time predicate. Nonzero result branches at `83b524` directly to return `83b53a`, with no flag mutation, timer request, owner/stop call or frame submission. Thus this path suppresses a **new event-timer admission**, not an already displayed frame.

For result0, `83b52a/52c` store1 at local event flags `208595/208594`; then `83b536 ->829c90` requests `(&handle20dbd4, callback83b49b, 250, 0)`. The timer implementation and invocation context stay opaque. Native R0 after the predicate/timer helper is not promoted into an acceptance/completion return contract.

The predicate's established semantics remain: disabled schedule flag returns0 without querying time; a nonzero flag returns0 inside the inclusive configured interval, including wrapping intervals, and1 outside. The minute query `8285d6` is controlled with valid minutes; its implementation is not followed. No configuration revision is changed by querying or crossing a time boundary.

`83b49a` does not call that predicate. While event flag `208594` is1 it increments count `208596` and requests another250ms callback. Its short-release branch uses the known deadline boundary `83b478` and calls the existing menu function at `83b4f8`. Long-count thresholds and their published actions are outside the tested short-event paths; no downstream action/security handler is followed.

## Discriminating unchanged-configuration witness

The same CPU state and configuration are used throughout:

1. At minute1199 in window480..1200, the gate admits the chain, sets flags1/1, and requests a timer.
2. Change only the controlled minute to1201 and call the gate again. Rejection makes no new timer request and leaves the existing flags unchanged; it does not stop the admitted timer.
3. Invoke the admitted callback with flag208594 still1. It increments count and requests its next timer **without a minute query**, even though the current controlled minute is outside the window.
4. A declared fixture-only clear of208594 represents release; no GPIO edge or hardware delivery is claimed. The callback's ordinary short-release path calls the actual known menu/publisher code. It clears measurement-active at `83b1ba`, changes current page1→2 at `83b228`, and publishes cause0f/page2 through `83b218 ->838aca`. No new time query occurs. These are already covered owner/session mutation sites.

The release uses declared deadline result0 and existing menu uptime/mode/copy/wake boundaries; it does not qualify a new clock or native input origin. Actual callback timing, GPIO identity/IRQ installation and OS callback conformance are unproved.

The fixture uses the pinned original menu's1→2 result. A staged menu helper may select a different page at the same native store site; this proof establishes hook routing and ordering, not a new menu variant's page values.

## Hook consequence

No independent time-crossing owner-generation hook is needed for this observed path. Do not invalidate the normal-model owner merely because a wall-clock predicate changes or a new input admission is refused. The actual later menu/cancellation writes advance the existing source-owned owner/session generation. Configuration window/flag setters still belong to the configuration revision transaction, including the established outer bulk commit **after83aed6**, not its earlier notification.

This supersedes the historical uncertainty in the time-policy row of `alias-closure/PRODUCER-HOOKS.md`; that pinned historical document/checkpoint is left unchanged. It does not add a time-generation port or alter accepted native event behavior. Adding automatic cancellation of an already-admitted chain at a time boundary would change the observed native behavior.

The concrete context boundary remains `83b588 ->83b514` and the opaque `829c90` timer backend. Those upstream/context bodies are not expanded. No new unidentified ownership store is found in the three selected functions. Shared source-token/transaction synchronization, native hook proof and the independent bounded submission/physical ownership gates remain implementation/integration work.

## Evidence

`check_policy.py` passes12 focused actual-instruction paths:10 mode/disabled/day/inclusive/wrapping admission cases, one cross-window continuation, and one ordinary release reaching existing owner stores. Gate cases preserve configuration and owner/session state; no selected path enters the frame emitter or stop routine. The receipt explicitly lists all controlled helper substitutions. `policy-checks.json` pins all three bodies and existing source receipts; `three-functions.txt` is the bounded listing. No prior core, packing or firmware suite is rerun.
