# Selected APP wake and consumer installation contract

The exact APP task826804 receives8-byte IO messages, loads their two words at
826874/826876 and calls82cfd6 at BL826878. Replace only that call site with
pwn_stock17_app_io. The shared original dispatcher stays untouched and remains the
fallback for all ordinary messages. The private eight-byte wake marker has an
otherwise unused type; it never comes from a new BLE opcode.

runtime_queue_wakeup_request calls original826898, which copies the eight-byte
marker to the native IO queue through12ed6(timeout0), then posts event2 to the
native event queue through the same API. It reports success only when both return
success. Failure after the first copy remains UNKNOWN: neither the marker nor a
runtime command is blindly replayed. Existing private-queue code faults/clears its
pending work and the next delivered marker drains the fault before other actions.

The selected adapter reads architectural IPSR/PRIMASK and refuses exceptions or
masked callers before touching OS queues. It therefore makes no unsupported
ISR/NMI/masked-RTOS legality assumption. Qualified producers must run in a supported
normal task context; other callers get a failed wake and existing fault behavior.
The ARM audit permits only the specifically checked read-only MRS IPSR form in
addition to its existing PRIMASK forms; no other wide instruction is enabled.

The APP consumer recognizes the full private marker and invokes the existing
bounded16-event drain. Other words retain the original two-argument ABI. Legacy
GAP security messages6..10 have no qualified source token and are always rejected
through the existing policy API; they cannot reach stock autoaccept/display/input.
This does not manufacture a fresh native source epoch or enable the missing
lifecycle producer. Qualified native lifecycle/activation and old-message draining
remain separate installation requirements.

app_io_check.py executes17 standalone cases and19 on the final object: native
IO/event acceptance/failure, masked and exception refusal, normal message ABI,
all five legacy rejection cases, private marker dispatch, and actual private tick/
fault queue drains. OS copy/results, logs and the ordinary stock/policy action
boundaries are explicit substitutes. Actual scheduler delivery/hardware context
is not inferred. No live capture or phone action is performed.
