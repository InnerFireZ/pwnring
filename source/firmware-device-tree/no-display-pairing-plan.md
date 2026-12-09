# Pairing without a numeric ring display

Scope: local source/SDK engineering review only. No radio, phone or firmware
writes. Three discriminating checks were completed; no ROM call was guessed.
The new policy belongs in a separate offline kit before any R11C integration.

## Latest stock evidence and minimal-change decision

The subsequently executed stock17 initializer0x82d630 already configures pairable
202=1, IO204=3, requirements203/214=1 with2-byte widths, fixed-passkey enable212=0
and automatic requests213=0. See
[actual initializer receipt](platform-port/hal-check/hal-wrapper-checks.json).
The stock is already displayless. Preserve its bonding-only flags1 instead of
introducing the previously proposed SC-preferred flags9. The isolated port/test
now uses1; the84-byte policy and hardware activation coordinator are unchanged.

A local policy window could remove the per-window pairable/apply dependency
entirely, without inventing synchronous completion: keep stock radio configuration
and intercept **all** events6..10 before the stock handler. Only a current-context,
generation-tagged Just Works10 request inside the completed physical window gets
accept1; all other pairing methods/requests are rejected2 and consumed. Expiry
clears enrollment and pending claims without a policy-induced disconnect. The
controller may remain connectable/pairable while application consent is closed;
this is deliberate stock-compatible signaling, not a claim pairing is radio-off.

This is coherent only if every relevant first-pairing route waits for the app
confirmation and no stock fallback can auto-accept. Callback lifetime/context,
event-generation capture and interception coverage remain unproven. Therefore
the current kit coordinator has not been removed or replaced by a success stub.
New phones should initiate normal Android pairing; opening a local window must
not force authentication on every unknown connection. Explicit encryption of a
known bond is separate. Current verified auth/encryption completion should be
recorded as a transport fact, independently of whether this policy initiated it;
it must never automatically confer owner/host rights. Existing bonded-but-unowned
connections and host enrollment need a coherent physical-consent path before
changing that flow. The narrow isolated correction now avoids authenticate calls
for unknown peers: the phone initiates pairing, accepted Just Works marks it
pending, and completed current-link encryption still precedes a physical claim.
Known owner/host peers can request encryption once; a physical window preserves
an already pending known-peer request rather than duplicating it. The kit still
uses the conservative hardware activation coordinator, not the final local-window
implementation. If RAM ownership is lost after reboot and Android does not
re-encrypt, ordinary forget/re-pair may be needed; automatic recovery is not proven.

The stock getter wrapper passes pointers through unchanged. Primary SDK
`gap_bond_le.h:820` uses `T_GAP_SEC_LEVEL *`; `gap_storage_le.h:521` uses an enum
identity-type output for RPA resolution. A hardware HAL must stage these into
aligned initialized SDK enum/u32 locals and validate/copy the resulting byte;
passing a one-byte variable or `out+6` directly risks overwriting adjacent state.
`gap_conn_le.h:200` raw-address type is explicitly uint8. Actual callee output
width and status semantics remain unbound, despite the narrow portable HAL API.

## Check1: the SDK distinguishes encryption from MITM authentication

Primary local SDK is the pinned BEE3 SDK1.4.1 in
`/tmp/orbit-r11c-sdk-reference/vendor/realtek/BEE3_SDK_V1.4.1/sdk`.
Its `inc/bluetooth/gap/gap.h:69` defines bonding0x0001, MITM0x0004,
SC-preferred0x0008 and SC-only0x0200. Its IO-capability enum at`:108` starts at
DisplayOnly0; **NoInputNoOutput is3**. A displayless bonded/SC-preferred profile is
therefore IO3 with requirements **0x0009**, without the MITM bit. This is a possible
SDK profile, not the selected target policy: actual stock evidence above favors
preserving flags1. SC-preferred is
not SC-only; do not add the SC-only requirement before controller/host validation.

`gap_le_types.h:344` defines:

| Value | Meaning |
| ---: | --- |
| 0 | No encryption/authentication |
| 4 | Encrypted, unauthenticated pairing |
| 5 | Encrypted, authenticated pairing |
| 7 | Encrypted LE Secure Connections, unauthenticated |
| 8 | Encrypted LE Secure Connections, authenticated |

`gap_storage_le.h:128` independently maps stored key types4/5/7/8 to the same
non-MITM/MITM distinction. Current isolated and production `peer()` only accept5/8;
Android `Protocol.authenticatedHidOwner` also accepts only5/8. Simply removing the
display would leave Just Works4/7 unable to claim/use the ring. Any new acceptance
must remain gated by completed current-link encryption, exact peer/role and a
fresh physical claim; never make every encrypted phone an owner. Rename the new
protocol helper to describe an **encrypted owner**, not MITM authentication.
Allow stronger5/8 keys already bonded, without requiring/displaying a new passkey.

Just Works lacks MITM protection during initial pairing. A physical window and
identity-bound owner claim limit enrollment; they do not turn Just Works into
cryptographic MITM authentication. Normal Android confirmation is controlled by
Android and may differ by host/bond state; do not promise a particular dialog.

## Check2: Just Works is currently rejected below the display

`gap_msg.h:51` gives auth-state event5, passkey display6, input7, OOB8, numeric
comparison9 and **Just Works0x0A**. `gap_bond_le.h:373` declares
`le_bond_just_work_confirm(conn_id,cause)`. `gap.h:173` and `bt_types.h:110,453`
give confirmation accept1/reject2. The actual R11C implementation remains unbound.

The corrected isolated `security_policy.c:87` accepts only display event6;
`security_ports.c:65` always rejects event10. Both must change together in the
new kit: accept **only Just Works**, only on the current connection in a completed
physical window; reject unexpected display/input/numeric/OOB requests without
inventing a PIN, showing digits or blindly accepting numeric comparison.

`gap_bond_le.h:168` says `le_bond_pair` starts pairing when unbonded and encryption
when bonded; its return value is not the later auth-complete notification. SDK
`gap_msg.h:180` describes conn/new_state/u16status; COMPLETE is1 and success is0.
Keep the corrected coordinator's explicit ready gate, close-before-open,
completion tickets, expiry and automatic security-request213=0 behavior.
Header prose calls requirement fields byte-sized, while SDK examples use uint16;
the existing port uses2bytes. Confirm exact R11C setter ABI before binding it.

## Check3: physical identity, HID permissions and recovery must agree

The corrected policy pins a claim generation but does not save the claimant
identity until physical confirmation (`security_policy.c:62`). Save the resolved
identity at the request, then compare it and the generation at confirmation and
auth changes. Pin raw connection context separately during enrollment: a new
Android RPA may not resolve to a permanent identity until keys are exchanged.
Requiring a resolved identity before first pairing could reject ordinary phones.
Generation tags must be captured when controller events are produced, rather
than assigning a new generation to an old queued event at consumption.

`firmware/mods/keyboard_assets.h` still requires MITM permissions for control-point
writes0x30, input reads3 and CCCD read/write0x33. SDK `profile/gatt.h:119` defines
MITM3 versus encrypted bit8. A future reviewed R11C schema must use the matching
encryption-only permission contract while retaining runtime owner/host checks;
otherwise Just Works pairing succeeds but HID access asks for unavailable MITM.
No production schema was changed in this review.

`hid_runtime.c` status operation0 returns before owner gating, while upload and
execution require the runtime owner. Preserve that status independence. Expiry or
pairing rejection must not add an owner requirement to stock UART/OTA or force a
disconnect. The old production expiry path disconnects unknown peers; the
corrected isolated coordinator does not. Actual stack failures may still disconnect.

## Isolated implementation and remaining gates

Use `no-display-security/` for portable policy/port tests, with no passkey/display
callback. Accept encrypted4/7 and stronger already-bonded5/8 only after current
completion and identity checks; require physical owner confirmation; reject stale
identity/session/window events. Keep apply/authenticate and all R11C hardware
bindings explicitly unresolved. No R12 addresses belong in this new hardware port.

Remaining gates: real stack-ready/apply/authenticate/Just-Works-confirm bindings;
current encryption versus stored key strength; raw-context and RPA identity
resolution; event-generation capture and fresh physical-button delivery; reviewed
HID permissions; RAM/layout/boot/charging tests; reachable independent recovery.
Owner has no recovery tools. No approved candidate exists, no firmware image is
created by this work, and old RT11CR Android installation remains offline-only.
