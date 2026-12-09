# Button and notify provider source review

Read-only implementation review, 2026-11-25. No native/security code execution,
new captures, device calls or production changes. Temporary ARM compile only.

## Findings

The additions do not fit the previous 524-byte rounded append headroom. A fresh
compile of current sources with the exact `prepare.py` ARMv6-M/Thumb-1 `-Oz`
flags measured the following bytes. Each object has zero writable allocation.

| Provider | Executable sections | Cantunwind | Allocated file bytes |
| --- | ---: | ---: | ---: |
| stock17_button.c | 708 | 64 | 772 |
| notify-binding/notify_binding.c | 324 | 24 | 348 |
| notify-binding/stock17_notify_backend.c | 22 | 16 | 38 |
| display-transport-port/uart_notify_state.c | 168 | 24 | 192 |
| pairable-binding/stock17_pairable.c | 28 | 8 | 36 |
| Total | **1250** | **136** | **1386** |

Production discards qualified cantunwind sections, so the relevant minimum new
code is 1250 bytes: **726 bytes beyond 524**, before section alignment, retained
roots, branch placement, or other changes. The previous dec9 placement map has
no UART metadata/provider symbols, so its 524 bytes cannot be treated as already
covering these metadata functions. Even if metadata were preexisting, the other
1082 bytes would still exceed 524. This is size accounting, not a final link or
placement proof. The preexisting `build/stock17-button.o` measured 760 executable
bytes and was not used as current-source proof; the fresh current-source compile
measured 708. No guard-preserving source simplification with a proved exact
saving was established in this bounded review.

No additional concrete source correctness defect was found within the declared
caller assumptions. In particular, the reported PRIVATE_READY problem is fixed:
button `storage()` now goes through `runtime_anchor_port()`, which checks the
private provider, alignment and ready cookie. Its separate 16-byte slot is
20eb28..20eb38, after the name record and inside20ec00; it creates no writable
ELF section. Prefix/state/queue/UART/name ownership remains separate.

## Checked behavior and required source assumptions

Button GPIO capture preserves original dispatch/result and captures the stock
pre-call down/type/count values. It marks a new start only inside the accepted
press timer boundary when the prior full stock state was clean; repeated HIGH
and release/repress with a retained count cannot invent a clean origin. Actual
LOW marks a matching ACTIVE origin RELEASED; standalone release clears private
origin and reproduces the original down-byte clear. Short consumes its origin
on either custom or fallback handling; hold requires matching ACTIVE/down state,
qualified cause and real elapsed time. Both retain the captured epoch. ISR or
entry-masked event dispatch falls back to stock, as do readiness, clock, epoch,
duration or queue refusal. All private critical sections restore the saved
PRIMASK; they do not unconditionally enable interrupts. Stock timer and fallback
calls run after restoring their caller's original mask.

The Thread-mode checks (`IPSR==0`, plus entry PRIMASK checks) do not identify the
APP task. The runtime owner clarified that button dispatch is a queue producer:
its locked copy and thread-safe nonblocking OS wake permit a normal/unmasked
timer task; APP task identity is not required for this producer. Notify direct
copy still requires its stated APP serialization. GPIO timestamp capture runs in
IRQ context after operational initialization. `stock17_clock.c` currently says
normal APP context; post-scheduler IRQ legality of that clock read must be an
explicit qualified source assumption, not inferred solely from `operational`.
No new native or hardware analysis was performed to close that assumption.

Notify metadata access uses the ready private provider independently of keyboard
allocation. Supplied nonzero source epoch must equal the current epoch, its
connection/service must match the live fields, characteristic index must be5,
and only exactly CCCD bits1 enable notifications. Stale/wrong observations leave
newer state intact; cold/unready/dirty/disabled metadata refuses sends. Snapshot
is serialized with saved-mask restore. The unlocked recheck compares epoch,
connection, service and live link before the exact16-byte copied send, and only
native result1 counts as immediate acceptance. Input is not retained and there
is no retry or remote-delivery claim.

As its header and source comment state, notify requires a genuine supplied-origin
producer and APP serialization keeping connection/subscription stable through
copy. The unlocked recheck does not itself establish freshness/atomicity. No
producer is installed by this source, so cold metadata remains disabled. The
existing receipt honestly records that gap; this review does not turn a late
four-argument callback into a source token or infer subscription from send success.

## Source checkpoint

- stock17_button.c: `750ac21d1d5bd90fb1feafa196e53a903e0ed5aaac85b70c8a00aa97622ec908`
- notify_binding.c: `de33729602eb3fe513e57240c0f013113b77823f16f25f432baf1221e3f9d71d`
- stock17_notify_backend.c: `fd4a0ef6402718f76c9bddeb30fbf831883072739dd74c25a5bb405ad2d109d7`
- uart_notify_state.c: `56091f2b0cc307a690bc311d6aed1c20c7d096c50ac1e0495ae11ca2da0e573a`
- stock17_pairable.c: `c129ac8f2856f7cec873ad7206adf994e7b608a7ccc985e9d11ac952a1f6367b`

Unverified: final placement, actual source installation/serialization, physical
button timing, IRQ clock contract and remote delivery. `flash_ready=false`.
