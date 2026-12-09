# Producer context and epoch proof plan

The version-nine helper is built only, with the same package and unchanged identity/transport guards. Its four ranges are stock anchor826400/256, dispatcher literal4b00/256, current pointer2016ac/4, and constructor lead816094/192. Each is repeated: eight reads and thirteen expected operations. No installation or launch was performed by this agent.

## Passed from current captured instructions

- Emitter81622c selects direct B0 delivery when byte207455 is zero. Call816290 is synchronous and precedes any legacy queue submission.
- Callback argument r1 is a pointer to a stack-local union word, which contains the message pointer. The pointed-to message is eight bytes and may itself be constructed on the producer's stack. Both must be copied/dereferenced before returning, not retained.
- The emitter does not examine the callback return value. A queue failure cannot be propagated to the producer merely by returning a failure code.
- Device-state constructor/checker816154 publishes its previous-state snapshot only after the callback returns. That history byte is not a freshness source at callback entry.
- Raw peer and handle getters operate on the current controller record table. These identify current stored context, not the historical connection instance that generated an already computed message. The handle can be reused.
- Authenticate81e0a4 ignores the underlying request return. Its status0 is not an authentication completion or freshness receipt.

## Not established: keep the integration gate closed

1. **Single producer/non-ISR:** the captured emitter has no task identity or IPSR check, and no internal lock proving serialization. Its synchronous BLX proves only same-context execution for each invocation. The primary gap_le.h contract documents delivery routing, not a single task or non-ISR guarantee. Application sample task loops do not establish the hidden stack's producer context. Symbolic os_task_handle_get/pxCurrentTCB addresses are SDK leads, not current native bindings.
2. **Connection2 versus authentication5:** the exact current constructors and all their actual callers are not yet captured. Buffer copying and an atomic queue do not prove that AUTH5 data was computed after the relevant CONNECT2 or belongs to its connection instance.
3. **Peer/handle reuse:** neither raw peer equality nor current handle equality excludes an older event computed for the same peer or a reused handle. Assigning the newest epoch while copying such an event would mislabel stale data.
4. **Activation/forwarding:** mode3002 is only a byte store. It does not drain outstanding legacy messages, synchronize tasks, install the callback, or preserve the stock B0 handler. The old stock callback ignores B0. Native startup placement and guaranteed stock forwarding remain separate integration proofs.

## Next bounded proof steps

**First, verify816094/192.** This is the only new current range in version9. The SDK module predicts three preceding0x40-byte constructors: AUTH5 at816094, subtype3 at8160d4, and CONNECT2 at816114. Until the fresh bytes match, these entries remain hypotheses. Check actual parameter extraction, eight-byte layout, and direct BL targets, including failure/disconnect causes.

**Then follow actual source callers, not only constructors.** The required evidence is the caller's native connection-record/handle validation, state mutation, and source-event identity before the constructor call. Establish whether incoming BT events carry an original handle or transaction token, how the caller maps it to the active record, and whether an old source message can survive a disconnect/new connection and still pass. If freshness is lost before the constructor, a new epoch attached inside B0 cannot repair it.

Seven SDK-only caller leads are recorded in `ninth-context-plan-leads.json`: AUTH5 callers81cf40 and81d352; CONNECT2 callers81dfea,81f1d2,81f464,81f480,81f4e2. **These are not proposed current read addresses.** The SDK already differs in mode and callback global layout. Current source ranges must be justified by an actual current call edge, matching exported function entry, or independently checked local alignment before requesting reads.

**Finally, prove execution context and order through the native task path.** Trace the source callers back to the actual stack task's message receive/dispatch loop and task creation entry. Show that CONNECT2 and AUTH5 are processed in a serial per-instance order and that ISR paths only enqueue correctly tagged source messages. For handle reuse, follow the disconnect cleanup, outstanding authentication state, record clear/reassignment, and original event validation. A single observed task handle or one successful pairing sequence is insufficient.

A runtime IPSR/non-reentrancy check could fail closed if an unexpected context is encountered, but it would be an additional guard, not proof that earlier native event computation was fresh. Likewise queue atomics preserve bytes/order once enqueued; they do not establish original event meaning.

## Completion conditions

Keep all production HALs disabled until the actual caller/task/order chain is proven, copied messages preserve the original connection generation, startup excludes legacy queue leftovers, and stock forwarding remains correct on queue overflow or cancellation. Require fresh native authentication completion for the same verified instance. No image or hardware call is part of this plan.

## Ninth capture update

The three predicted constructors are now verified in current code. They serialize only their register arguments and contain no instance/order check. Independent actual stock-task routing establishes82685c->83bea0->selector107->current815db0; this is the next native handler to trace and means a BT-task assumption is unwarranted. Complete stack-start816404/128 to expose its callback literal as a second current-code lead. See ../hal-check/RE-STATE.md for exact evidence and pending gates.
