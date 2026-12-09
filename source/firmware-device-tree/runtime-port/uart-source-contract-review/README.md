# UART callback activation: bounded supplied-SDK review

Result: the inspected ordinary GATT service API supplies a valid callback ABI,
but does not close the current-ring source-ownership/serialization contract.
No production adapter can be installed honestly from these inputs alone.
The preferred64e component and prepare.py remain unchanged; no tests or device
operations were run.

## Concrete ABI and ownership gap

The supplied BEE3 SDK1.4.1 profile_server.h:172 defines a seven-argument attribute
write callback. Current hid_runtime.c:261 pwn_uart_write takes nine arguments:
the seven native arguments, then explicit source epoch and peer identity.
It cannot be directly assigned or cast into that native callback slot. The
extra origin arguments must come from a qualified source adapter.

The SDK CCCD callback at profile_server.h:175 supplies only connection, service,
attribute and bits. notify_binding.c:18 pwn_uart_notify_observe additionally
requires an explicit source token. Neither the callback table at:190 nor
server_add_service at:281 includes per-connection user context or a generation
cookie. The post-write callback at:161 adds neither epoch nor peer identity.
Sampling runtime_current_epoch at an unqualified late callback does not prove
that callback belongs to that source epoch.

## The global registration callback is not a replacement UART hook

profile_server.h:98..104 enumerates general server events: service registration,
send completion and service clearing. Read/write/CCCD callbacks instead belong
to T_FUN_GATT_SERVICE_CBS and are supplied when the specific service is added.
The reference simple_ble_service.c:463 installs that table; its service-owned
application callback is a separate static pointer set at:475. Attribute writes
and CCCD changes call that separate pointer synchronously at:329/:440.
Consequently, server_register_app_cb does not by itself install either missing
UART producer. Replacing the shared general callback also cannot silently claim
preservation of the original stock callback owner.

The reference source passes callback_data from its stack and borrows p_value.
It is not a contract allowing those pointers to be retained after the callback;
the existing runtime's immediate event copy must be preserved. The write-buffer
API at profile_server.h:400..432 documents a separate explicit retain/release
protocol restricted to write_attr_cb, not an origin token or subscription getter.

## Exact remaining evidence

The sample ble_peripheral/app_task.c:72..95 demonstrates one APP event loop
calling gap_handle_msg. It does not prove this ring's UART callback task,
serialization through native copy, or old-callback invalidation before a reused
connection ID. The inspected service ABI has no source-generation field that
could provide those guarantees on its own.

What is missing is a current-target implementation or authoritative vendor
contract establishing the UART service's callback owner/registration path,
per-link callback lifetime and dispatch ordering across link reuse, and the
serialized source origin from which the adapter may capture epoch/peer before
an asynchronous hop. That source contract must preserve the original callback
forwarding and data lifetime. No lifecycle/authentication tracing, alternative
probe, secret RAM, live diagnostics, or approval is proposed by this review.

This is a new concrete seven-versus-nine callback ABI/registration distinction,
not another CCCD getter search or repeat of passing fixtures. The existing
activation audit already establishes that pwn_uart_write and
pwn_uart_notify_observe are uninstalled. Supplied reference examples do not
change that observation. Evidence hashes and line anchors are in receipt.json.
`flash_ready=false`.
