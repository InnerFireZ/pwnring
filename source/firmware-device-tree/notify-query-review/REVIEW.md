# Current UART CCCD synchronous-query review

One actionable finding: the inspected local SDK and already qualified current
GATT paths provide no documented synchronous getter of the live connection's
UART CCCD. This proposed alternative therefore does not yet justify binding
`runtime_notify` without its existing subscription guard.

## Exact public API evidence

The installed BEE3 SDK1.4.1 `sdk/inc/bluetooth/profile/profile_server.h` declares:

- Line175: `P_FUN_GATT_CCCD_UPDATE_CB(conn_id, service_id, attrib_index, ccc_bits)`.
  This is an update callback, not a current-state getter. Its prototype carries
  no source-generation or atomic identity promise.
- Line394: `server_send_data(conn_id, service_id, attrib_index, p_data, data_len,
  type)`. Its documented result is send success/failure, not a synchronous read
  of subscription state or proof of remote delivery.
- Lines397/451: `server_get_start_handle(service_id)` returns a service handle.
- Line432: `server_get_write_cmd_data_buffer(conn_id, pp_buffer, p_offset)`
  returns write-command storage and is documented for use only in `write_attr_cb`.
  Neither getter returns a characteristic's current CCCD.

`profile/gatt.h` lines193..199 defines default/notify/indicate CCCD bits and
lines245..247 defines the CCCD application-update flags. These definitions do not
add a getter or make a static attribute-table value the connection's state.

A bounded search of the local public Bluetooth headers for `server_get_cccd`,
`get_client_char_config`, `cccd_info`, and get/CCCD name combinations found one
related getter, in `gap/gap_storage_le.h` line558:

```
bool le_get_cccd_data(T_LE_KEY_ENTRY *p_entry, T_LE_CCCD *p_data);
```

Its documentation at line524 explicitly describes the CCCD information of a
**bonded device**, taking a key entry and output storage. This is not a documented
per-connection/service/attribute live-state query. The example first finds a key
entry and reads its stored CCCD data. No freshness, current-link binding or atomic
identity contract is provided. It must not be relabeled as the proposed live UART
subscription check. No stored records or device data were read during this review.

## Existing current-ring evidence

`runtime-port/GATT-SEND.md` and the existing captured send checks qualify caller
buffer copying and immediate acceptance through the current native send path.
`display-transport-port/native-submit-checks.json` explicitly records
`cccd_subscription_enforced_at_this_boundary=false` and
`remote_delivery_proven=false`. `notify-queue-checks.json` records no CCCD inspection
in the measured outgoing functions before enqueue. This does not make a claim
about unmeasured later queue processing, and acceptance cannot stand in for the
missing current-subscription query.

The existing transport checkpoint also records that the stock UART CCCD callback
only logs, and that the reserved metadata API still requires an already qualified
source/current token. This review does not reinterpret or bypass that contract.

## Result

There is no available exact current-native query address/ABI to hand to runtime
from the inspected public API and existing qualified receipts. Keep the current
owner/epoch/live-connection, subscription, copied-buffer and acceptance safeguards.
Do not substitute bonded CCCD storage, static table flags or send acceptance.
Only a documented and current-unit-qualified live getter contract could close
this specific alternative; no new ROM, device or other task is requested here.

Evidence hashes and exact inspected file paths are in `evidence.json`.
No production sender or callback is implemented. `flash_ready=false`.
