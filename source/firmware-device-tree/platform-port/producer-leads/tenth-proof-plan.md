# Version10 bounded proof plan

Build only: same helper package, exact stock12/HW/MAC pins, repeated anchor/literal/current-pointer gates, unchanged CCCD transport. New code ranges815db0/256 and816404/128 are both justified by actual current dispatch/call edges. No SDK address translation or producer-thread assumption is used.

## Trace the application-task route

Already verified: actual task creation targets826805; its non-IO branch82685c calls83bea0; wrapper83bea0 invokes selector107; the captured active dispatcher selects815db0. Event2 instead follows the application's IO queue branch. This identifies a real application-task entry into GAP processing; it does not yet identify every producer context.

At815db0, inspect the event discriminator, source queue receive/pop, pointer ownership, and actual dispatch targets. Establish whether state constructors execute inline on this task or are submitted to another context. Follow original source handles/tokens and native record validation before source arguments become CONNECT2 or AUTH5 bytes. A serial consumer does not by itself prove that previously computed source events belong to the newest instance.

## Complete native startup

Already verified: selector100 reaches816404; the captured prefix checks810ed0, stores application queue handles through81eb94, creates an internal four-byte-element queue, and calls813afc. Complete816404/128 to read its missing literal pool and identify the actual callback pointer and registration argument. Do not guess that pointer from SDK layout.

## Invocation is not completion

- gap_handle_msg/selector107 is a void dispatch API. Its return supplies no readiness or authentication receipt.
- gap_start_bt_stack/selector100 returns a boolean result byte:1 success,0 failure. The primary contract describes sending a registration request. Until the actual response path is traced, an API true result is not proof of fresh stack-ready state; require the applicable current GAP state event.
- Authenticate81e0a4 calls its internal request function, ignores that function's return, then returns0. Fresh authentication completion for the same verified instance remains mandatory.
- Direct-mode3002 is a byte store. It supplies no queue-drain, activation-order, or source-freshness acknowledgement.

After capture, stop before unread callees, test only measured ARM paths with explicit substitutions, and record any next exact source-code ranges. Constructor2/5 byte layouts are already established; the remaining gate is original source-instance ordering, not buffer copying. No image, live controller API, enabled binding, or additional phone action is part of this chunk.
