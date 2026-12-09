# Copied-event queue storage and unbound task contract

`event_queue.c/.h` implements one bounded16-record queue. Each event is36bytes;
the576-byte array plus six32-bit fields (read/count/latest epoch/fault/fault-event/
epoch-exhausted) totals **600bytes**, aligned4. No heap is used. The separate
`.bss.pwn_event_queue` section requires verified linker placement; no address is
assigned by this component. State2108 plus queue600 uses2708 of the3008bytes
available from the proposed state base, leaving **300bytes** for other private
port storage. The8-byte anchor and8-byte alignment gap are outside that3008 span.
Actual RTOS timer/queue handles, heap/stack and callback registration remain
separate unverified requirements; this is not a total integration-fit claim.

All queue mutations and copies use the **unbound** `runtime_irq_lock/unlock`
pair and restore the exact previous mask, including an already-masked caller.
The contract is a single-core M0 with all participating producers serialized by
that mask; NMI/fault handlers are not producers. No RTOS wakeup call runs inside
the component's critical section. An outer caller may already be masked, so the
actual wakeup binding must be safe for every verified callback/ISR/task context.
The host model checks mask preservation and a producer reentering during wakeup;
it does not prove real preemption/RTOS behavior.

`event_queue_lifecycle` atomically checks the producer's expected previous epoch,
advances it and copies the verified CONNECT/DISCONNECT snapshot. Old callbacks
cannot mint a new epoch using stale expected state. Generic pushes reject
lifecycle records, forcing the binding to use that atomic route. The real
controller source must deliver lifecycle callbacks in verified order; queue commit
order cannot establish actual controller chronology by itself. This is an
unbound producer integration gate. Authentication/commands retain their captured
epoch; the runtime compares them against the latest epoch at consumption. Global
ready/apply tickets and local hold escapes are retained across connection changes.

On full queue or wakeup failure, pending work is quarantined by discarding all
unconsumed records and setting a sticky fault. New records stay blocked until the
sole application consumer handles a synthetic `RUNTIME_FAULT` and acknowledges
the fault through `event_queue_take_fault`. The core clears execution/upload/LCD
even when that fault crosses an epoch change; with no runtime allocation it
clears the fault without requiring ownership. Previously delivered events cannot
be rolled back. Dropped activation-completion records can leave the conservative
pairing coordinator pending: real resynchronization/reboot behavior is still a
hardware gate, never a fabricated completion.

`runtime_queue_wakeup_request` is **unbound**. A true return means only that a
wakeup request was accepted, not that app IO has run. The actual wakeup handler
must invoke the APP-only `qring_runtime_dispatch_queued` bounded drain and honor
rescheduled wakeups until empty. Wake coalescing must not lose a producer racing
the empty check. A failed wakeup cannot guarantee the app will observe the fault;
a proven later wake/watchdog/poll or recovery path is still needed.
`EVENT_WAKE_UNKNOWN` means a wakeup failed after copying; an earlier wakeup may
already have consumed the record. Do not interpret it as rollback or retry the
operation automatically. `EVENT_STALE` means an obsolete record was intentionally
discarded and must not poison the new connection. The boolean
`runtime_enqueue_event` bridge treats STALE and UNKNOWN as transport-accepted
without any automatic retry: only the consumer emits a command application ACK.
BLOCKED invokes the sticky fault path. Android must retain separate ATT and app
ACK semantics. `qring_runtime_lifecycle_produce` exposes the richer result and
updated epoch explicitly; actual producers may not manufacture a fresh expected
epoch for a late old callback or route lifecycle events through generic GAP.

Epoch exhaustion never wraps or reuses0. It quarantines this queue until a real
cold boot with fresh core/ownership state. `event_queue_boot_init` is not a live
reset/retry API. Stock OTA and ordinary UART stay outside this private queue, but
actual status/OTA liveness and consumer wakeup are not proven by this component.

Host tests cover FIFO/full/wrap/source-copy, stale lifecycle and ordinary records,
global tickets, nested mask preservation, reentrant producer, wakeup failure and
epoch exhaustion. ARM size/section accounting is recorded by `prepare.py`.
There is no hardware binding, native RTOS call, full firmware image or device test.
