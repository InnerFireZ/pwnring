# Public SDK pairable-policy configuration contract

One finding: this SDK supplies `gap_set_pairable_mode()`, but its public wording
and examples do not establish the stronger, token-correlated **applied host-policy
completion** contract required by `sec_port_apply_pairable`.

## Exact supported API

The local BEE3 SDK1.4.1 `sdk/inc/bluetooth/gap/gap_le.h` includes `gap.h` at line28.
The requested name `le_bond_set_pairable_mode` is absent from the inspected
`gap_le.h` and `gap_bond_le.h`. The corresponding declaration is in `gap.h:431`:

```
T_GAP_CAUSE gap_set_pairable_mode(void);
```

Its comment at426..430 describes making the device pairable and returns
`GAP_CAUSE_SUCCESS` for operation success, other causes for failure. The cause enum
at154 defines success as0. This is a documented public configuration operation,
separate from setting individual parameters.

`gap.h:203` declares `GAP_PARAM_BOND_PAIRING_MODE` as a read/write uint8 parameter.
`gap_set_param` at397 sets a GAP parameter; `gap_get_param` at423 gets a GAP common
parameter. Neither getter documentation identifies a separately applied active
host-policy state, generation or completion barrier. The bond-manager getter in
`gap_bond_le.h:165` similarly documents getting its own parameter values; the
pairing-mode enum belongs to the common GAP parameter list.

The SDK central example `src/sample/ble_central/user_cmd.c:182..190` sets the
configuration parameters, calls `gap_set_pairable_mode`, then immediately returns
its cause as a command result. The scatternet example at248..256 does the same.
They contain no pairable-policy completion/readback check. The initialization
example in `src/app/keyboard/main.c` also sets common pairing-mode parameters;
it supplies no additional completion guarantee.

## Precise documentation gap

The phrase operation success is the only return-completion description for
`gap_set_pairable_mode`. It does not explicitly state when the applied policy
changes relative to return, identify an actual-state getter, or name a dedicated
pairable-policy completion callback. A bounded search of the public GAP callback
and message headers found no named pairable-mode completion event.

The same `GAP_CAUSE_SUCCESS` wording is used immediately below in the documented
asynchronous `gap_write_airplan_mode` contract (`gap.h:434..438`), which explicitly
says its result is notified by callback. Thus the generic cause wording alone
cannot decide synchronous application versus accepted configuration/submission.
This review does not classify the pairable operation as necessarily queued; the
public materials simply leave the required distinction unresolved.

## Integration consequence

The exact supported C API name/return is now identified. The inspected SDK-only
contract does not justify emitting `PAIR_APPLIED` from its successful return or
from common-parameter readback. Preserve existing token/epoch and completion
safeguards; do not manufacture an application completion or weaken the port.
No stronger currently supported source path was established in this bounded
review. No native/ROM inspection, device calls, pairing attempts, production
edits or broader investigation was performed.

`evidence.json` records the exact public source hashes and line references.
`flash_ready=false`.
