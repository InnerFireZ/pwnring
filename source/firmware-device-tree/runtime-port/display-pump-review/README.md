# Whole-packet APP pump: bounded feasibility result

The proposed pump is plausible for the observed display path, but its installation
is not qualified by this five-function chunk. No driver, new port, timeout,
canonical source change, native execution or device operation was performed.

`assess.py` pins the exact stock17 original and reviews only83af72,83b3f6,
83b39c,83afe6 and83b6c2. It saves the bounded listing and static reference
candidates in five-functions.txt/receipt.json. The whole-image aligned reference
scan is conservative; it is not complete proof against computed indirect access.
Existing saved exports/receipts are reused rather than rerunning their fixtures.

## What the supplied code establishes

The observed direct path is83af72 ->83b3f6 ->83b39c. Known native direct callers
of83af72 are838a1e and83b17e; the only observed direct lower-sender call is
83b44e inside83b3f6. No additional literal pointer to those sender entries was
found in the bounded target-reference scan.

83b3f6 constructs the55aa-prefixed18-byte packet on its stack, applies the
existing orientation transform, updates brightness timing through83b6c2 and
passes the packet to83b39c. Returning an asynchronous enqueue replacement must
copy the complete packet before that stack storage disappears. It must preserve
the current frame/transform/brightness semantics rather than retaining a pointer
or recursively invoking the hooked entry.83af72 also calls83adf6 afterward;
the existing transport checkpoint records that entry as BX LR with no frame
cache. It is not a current-normal-model store or a completion publisher.

83afe6 constructs normal frames and ultimately calls83af72. Its pointer83afe7
is stored at83b1f8 and loaded at83b198. That establishes an indirect callback
reference, not the callback's task/IRQ context. This chunk does not relabel it
as an APP-only producer.

## Resource and ingress closure still needed

UART0 base40012000 is also consumed at839662,83a17c,83b384 and
846d8a/846db8/846de2/846e2a. Those contexts are outside this five-function body
review. They may include initialization or receive logic; merely finding the
base does not prove an additional transmitter. Conversely, they cannot be
discarded as harmless without classification and ownership/context evidence.
Generic senders accepting a base argument also need call/reference coverage.

Thus the observed common display entry is a candidate interception point, not a
proved sole UART writer. The next UART application-function map belongs to the
display worker; it has the exact unresolved references above. The frame-length
and producer-context contract for838a1e is also outside this chunk. No hooks may
be installed on the assumption that a byte-copy queue automatically closes all
those ownership contracts.

## Distinct controller framing gap

The actual packet is18 bytes but the supplied UART FIFO holds16. Native83b39c
polls0x20 until the FIFO is empty, writes16 bytes, then polls again and promptly
writes the2-byte tail. An APP pump that returns after one bounded FIFO step may
wait until a later20ms application tick to emit that tail.

Never abandoning or restarting the partial packet is a useful local invariant;
it avoids one source of sender corruption. It does not establish that the
external controller tolerates the resulting inter-byte gap. A receiver timeout
could discard the prefix before the tail arrives. There is no supplied
controller gap-tolerance or suitable service-latency contract in the inspected
evidence. No timeout, resynchronization mechanism, ISR ownership or timing bound
is guessed here.

Even with sole-writer ownership, a bounded pump therefore still needs a qualified
packet-progress/service mechanism compatible with the controller's framing. If
FIFO readiness never returns, it can preserve offset and keep the application
responsive, but cannot claim physical restore or completed delivery.

Final result: **no install from current evidence**. Needed before driver code:
complete current application UART-writer/resource/context classification and a
controller-compatible packet-progress contract. Submission is not visible-pixel
completion. `flash_ready=false`.
