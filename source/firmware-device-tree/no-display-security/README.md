# No-display pairing preparation

Portable offline kit only. No complete firmware image, actual R11C bindings,
radio operation, numeric display or installation approval is included.

The activation coordinator and test are copied unchanged from
`analysis/hid-project/next-ring-1.02.03`. The derived policy accepts encrypted
levels4/7 and stronger existing5/8 keys, with physical enrollment/owner confirmation
and current peer identity/generation checks. Level0 and stored key strength alone
do not grant a role. New pairing accepts Just Works0x0A only; events6..10 are
consumed so the stock auto-accept/display/input paths cannot run accidentally.
Unexpected display/input/OOB/numeric events are rejected, never displayed.

The ports preserve stock17 IO3 and bonding-only requirements0x0001, without adding
MITM or SC-preferred requirements. OOB is disabled,
fixed passkey disabled and automatic security-request213 disabled on boot/open/
close. Actual apply/authentication and HAL functions remain unresolved. No R12
ROM addresses were copied into this kit. Stock17's actual initializer0x82d630
uses IO3, requirements203/214=1 with2-byte widths, auto213=0 and pairable202=1;
see [stock initializer evidence](../platform-port/hal-check/hal-wrapper-checks.json).
The earlier proposed flags9 would have added unrequested SC preference and was
removed after this actual-stock evidence. A successful mocked callback is not an
actual R11C controller completion.

A simpler local-only physical window is now the preferred design to investigate:
leave stock pairable/settings intact, intercept every pairing confirmation before
the stock auto-accept path, and accept Just Works only within the local window.
It could eliminate per-window pairable/apply operations, rather than pretending
their completion is synchronous. This kit's84-byte policy/coordinator is still
the earlier conservative design, not that replacement: it still uses verified
hardware close/open activation for a physical window. Unknown phones initiate
normal Android pairing; opening their window performs zero authenticate calls.
An accepted current Just Works event marks remote pairing pending, and only its
fresh completed-encryption event allows a later physical owner claim. Known
owner/host peers may explicitly re-encrypt once; opening a window preserves an
already pending known-peer request. Submission failure allows an explicit retry,
without disconnecting the status connection. Do not integrate this kit as
proof of the local-only proposal. Confirm callback coverage/freshness, unsolicited
current-link encryption facts, known-bond encryption and independent recovery first.

Owner/host identities here are RAM state. After a full reboot loses that state,
an already bonded phone may need normal Android forget/re-pair if its OS does not
re-encrypt and re-establish this policy's completed security context. This is an
unresolved UX/recovery path, not a promise of automatic owner recovery or a reason
to permanently gate UART/OTA on owner state.

HAL enum-output ABI also remains a binding gate. SDK security level3610 and RPA
resolution370c have enum output pointers; stage into aligned initialized SDK
enum/u32 locals, validate status and values, then copy into the port's byte fields.
Never pass a one-byte local or `out+6` directly to those SDK/controller functions.
The raw address getter3502 explicitly has a byte type output. The kit's byte HAL
interface does not authorize forwarding its output buffers to ROM unchanged.

API differences from the earlier kit are deliberate:

- `sec_gap(s,msg,event_generation,now)` takes the connection generation captured
  when the event was produced. Pair/auth events from an old connection are ignored
  by this policy; pairing events are still consumed to avoid stock auto-accept.
  The caller separately routes verified connect/disconnect through `sec_connect`
  and `sec_disconnect`. Do not relabel queued events with the newest generation.
- `sec_port_link_context` supplies the current raw endpoint, including an RPA,
  independently from `sec_port_identity`, which supplies a resolved stable peer.
  This permits first pairing before an unknown RPA has an IRK-based identity.
- `auth_complete` describes completed current-link security, not MITM protection.
  No passkey/display hook exists. Request/physical-confirm owner APIs preserve
  the claimant's resolved identity as well as its connection generation.
- The physical confirmation caller must verify a fresh press initiated after
  the pending claim. Button timestamps/ticket capture remain a real integration
  gate; this module does not invent hardware event freshness.

Run `/usr/bin/python3.13 analysis/r11c-1304-stock/no-display-security/prepare.py`.
It runs four host suites with address/undefined sanitizers, compiles Cortex-M0+
Thumb1 objects and links only a relocatable `.o` with explicit unbound symbols.
The receipt records exact source hashes, ARM state sizes, read-only sections and
instruction checks. It never creates an OTA `.bin` or a linked firmware image.

`keyboard_attributes.c/.h` is an isolated schema fixture copied from the current
keyboard-only service. Its45-byte ReportID5 map, eleven records, declarations,
properties and descriptor values are unchanged; only control-point write, input
read and CCCD permissions use SDK encryption-only constants0x80/0x08/0x88.
The host test includes the primary SDK `gatt.h`, compares all other bytes with the
legacy header, checks zero MITM requirements and no writes on read-only entries.
The separate M0 data object has122read-only bytes, no functions or unbound symbols;
the SDK's ARM attribute stride28/permission-offset24 is compile-time checked.
The existing `analysis/hid-project/keyboard-port/build_assets.py` HID parser
confirms the unchanged descriptor is exactly one64-bit input report withID5.
Production `firmware/mods/keyboard_assets.h` and all runtime role checks are
untouched. No status/UART/OTA attribute permissions are added to this fixture.

These are exact SDK macro and ABI checks, not proof that the ring's active server
accepts these permissions; that remains a hardware-port integration gate. SDK
examples did not independently exercise the encryption-only bits in this search.
The existing read/send owner/host authorization must remain in the final adapter;
the schema grants no owner role or automatic script execution.

Actual HID permission enforcement, encryption/identity/event bindings,
private RAM, stock boot/charging/display/button behavior, UART/OTA independence
and a physical recovery route remain unverified. Just Works has no initial-pairing
MITM protection. The owner has no recovery tools. Production Protocol/service,
old kit and existing firmware sources remain unchanged by this preparation.
