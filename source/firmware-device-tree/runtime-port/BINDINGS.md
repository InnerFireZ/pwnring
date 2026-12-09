# R11C baseline/review comparison; current preferred status in PREPARATION-GATES.md

`abi_candidate.c/.h` is a review-only compiled contract. It defines **zero** actual
`runtime_*`, `sec_hal_*` or security-completion hardware ports. New `candidate_*`
externs deliberately prevent a complete link. No address, callback registration,
mode switch, thread getter or production enable flag is supplied. The positive
APP/source guards in tests are explicit synthetic prerequisites, not new evidence.

## Primary evidence used

The preserved stock17 package SHA256 is
`2d0f480efde36a17bdd1896020fff2a4f2b3105da72077b1d0b9664a29aaf1c2`.
Read-only evidence is [hal-map.json](../platform-port/hal-check/hal-map.json),
[native producer21 cases](../platform-port/hal-check/native-producer-checks.json),
[native security14 cases](../platform-port/hal-check/native-security-output-checks.json),
and [platform ABI routes](../platform-port/port-map.json). The local primary SDK
`gap_le.h:90/131..200`, `gap_callback_le.h:869`, `gap_conn_le.h:200`,
`gap_bond_le.h:297/337/373/412/450/820` corroborates the callback, raw-address,
confirmation and enum-output declarations. Captured instructions decide the
actual output widths and lifetimes; SDK prototypes alone do not decide them.

- Native emitter81622c calls synchronously at816290: R0=B0, R1 points to **one
  pointer word** whose target is an ephemeral8-byte message. Copy those bytes
  before return. Device-state816154 stores its new previous-state snapshot only
  after return; using that historical snapshot in the callback is wrong.
- Native level81d934 initializes/writes one byte; resolver8200a4 writes six bytes
  plus one type byte, without validating the type. Guarded aligned staging from
  `platform-port/hal-check/buffer_stage.c` is reused unchanged. Failure preserves
  caller outputs. The raw-address81ecd0 getter accepts any nonzero record state;
  handle81ed08 requires exactly1. Neither peer tuple nor handle uniquely IDs a
  reconnect, and a stored level is not current encryption.
- Authenticate81e0a4 returns0 after ignoring811942's internal result. The candidate
  calls this result **WAIT**, never request accepted/authenticated. Fresh qualified
  auth-state5 completion, current epoch/context and policy checks remain required.
- `pwn_candidate_reject_pairing` dispatches6/7/8/9/10 to the matching verified
  wrappers with cause2; input7 supplies passkey0 with REJECT, never displays it.
  There is no candidate accept API. The real physical-window accept path stays
  blocked by source freshness and controller completion gates.

## Why producer publication cannot be bound yet

`pwn_candidate_le_capture` copies B0 into private stack storage before invoking
`candidate_require_ordered_producer`. That guard and `candidate_publish_gap_copy`
remain **UNBOUND**, as does `candidate_require_app_io`. Failure consumes the B0
record and marks the private queue fault; it never falls through to stock
JustWorks autoaccept. Non-B0 calls preserve the original arguments/return through
an unbound old-callback chain. Native emitter ignores the B0 return value; the
candidate's private copied/not-copied result is not an application completion ACK.

The missing source proof cannot be replaced by reading the latest queue epoch,
raw address or handle at callback entry: a native record may have been computed
before the callback, and an intervening reconnect could reuse those same values.
Required before implementing either source extern:

1. Verify connection-state2/auth-state5 constructors and their actual callers;
   establish when message data and connection-table/handle fields change.
2. Establish one serialized producer thread/non-ISR context across ALL relevant
   constructors, or a source-side origin token captured before message creation
   whose ordering can be proven. IRQ locking a later callback alone is insufficient.
3. Establish boot activation before legacy traffic or a proved drain/transition;
   mode setter81eb88 and callback setter820098 only store a byte/pointer. Preserve
   other callback types and explicitly route copied B0 to APP IO; old82d002 ignores
   B0 and cannot supply that forwarding. Unknown callback ownership must fail closed.
4. Only then connect lifecycle to atomic advance+copy in `runtime_bridge.h` and
   ordinary/auth records to their already-qualified source epoch. Never refresh a
   late event's expected epoch to force it through. Verify APP wake/task delivery,
   IRQ-mask restoration, producer races and fault/recovery delivery on real ports.

The host and actual compiled-M0 fixture demonstrate the copy/ABI/guard contract,
including source-buffer mutation during publication, absent guards, failed query
outputs, byte/word enum staging, no numeric-accept path and WAIT-only authentication.
They cannot establish any of the four missing native facts above.

## Complete remaining real-port checklist

The original core had38 undefined symbols. Queue bridge resolves current_epoch,
enqueue_event, mark_queue_fault and take_queue_fault; software division resolves
the two EABI divide symbols; actual wakeup adds one dependency: **33 remain**.
Every row below remains UNBOUND in the baseline/candidate comparison objects.
The separately selected [stock17 object](STOCK17-BINDINGS.md) now resolves exactly
four source ABIs, reducing its remaining real-port list to29. Candidate names do
not replace any port. Selection still does not activate a hook or prove hardware.

| Real symbol | Current evidence; remaining binding requirement |
| --- | --- |
| `runtime_anchor_port` | RAM fixture proposes20e030/8B anchor and20e040 state; real initialization, ownership and lifetime binding still required. |
| `runtime_brightness_on` | Physical brightness source/value and safe display ownership unverified. |
| `runtime_brightness_off` | Same, including charging/normal display preservation. |
| `runtime_connection` | Selected stock17 byte209bde getter; native CONNECT updates it after APP state, so APP-LINK.md forwarding order is required. Native source-origin epoch remains separate. |
| `runtime_disconnect` | Selected request-only83c4a7 wrapper/selector3506 with ID<255 guard; void interface does not infer request acceptance or completed disconnect. |
| `runtime_display` |83af73(frame,16) byte ABI verified; physical glyph/color/completion and normal-display ownership unresolved. |
| `runtime_free` | Correct allocation ownership/release path, or exact private single-block implementation, unresolved. |
| `runtime_frequency` | Selected documented2001ec flag and actual native selection:0=32768/1=32000, all other values refuse. Monotonic source stability remains in ticks contract. |
| `runtime_irq_lock` | Actual producer contexts and narrow saved-mask contract must be established; no NMI producers. |
| `runtime_irq_unlock` | Restore exactly the prior mask; task/wakeup integration unresolved. |
| `runtime_link` | Selected stock17 byte209bdd getter matches native ready82d322==2; CONNECT/disconnect writer order tested in APP-LINK.md. No private write or source-epoch proof. |
| `runtime_malloc` | State2108B private backing/init/lifetime and allocation-failure path must be bound without clobbering stock. |
| `runtime_name_apply` | Name/advertisement write ABI and real completion unverified. |
| `runtime_name_restore` | Preserve normal identity and prove restoration/completion. |
| `runtime_notify` | Actual UART notify ABI, subscription/current connection and buffer lifetime unresolved. |
| `runtime_queue_wakeup_request` | Selected826899 nonblocking two-queue request plus APP826878 consumer adapter; exceptions/masked contexts refuse. APP-WAKE.md tests failures and real private drains; actual scheduler/source contexts remain unverified. |
| `runtime_server_register` | Selected83c009/current3102 retains308B attrs and three callbacks; GATT-SEND.md requires capacity6 and once-only attempts. Activation completion/live capacity and contexts remain separate. |
| `runtime_server_send` | Selected83c0d3/current3108 path copies caller bytes before immediate acceptance; GATT-SEND.md proves bounded rejection/ownership. Remote delivery, subscription and full HID release behavior remain separate. |
| `runtime_stock_gap` |82ced9(message8) route known; APP-only preserve copied dispatch, intercept all6..10 before stock autoaccept/display/input. |
| `runtime_stock_hold` |838acb shared API; only physical83b4dc qualifies as hold. Preserve original cause/short arguments. |
| `runtime_stock_ota` | Exact original callback ownership/ABI/buffer lifetime and independent recovery still required. |
| `runtime_stock_single` |83b1a9 shared API; only physical83b4f8 qualifies as short press. Preserve stock cause. |
| `runtime_stock_uart` | Stock callback82d065/slot209c10 lead; exact write ABI, passthrough and callback ownership binding required. |
| `runtime_ticks` | Real monotonic RTC domain/wrap handling and physical-start timestamp source unresolved. |
| `runtime_timer_start` | Selected guarded20ms periodic create13635/start13671, delete136e1 after rejected start; documented API/handle outcomes tested. Callback liveness/context and real APP wake remain unverified. |
| `sec_hal_bond_set` |83c61d/selector3600 wrapper verified; active81e17c body and controller/cache semantics unresolved. |
| `sec_hal_gap_set` |83be37/selector102 argument widths verified; cached setters do not prove activation. |
| `sec_hal_get_level` |83c74d/81d934 byte output known; candidate stages safely, but fresh completion remains separate. |
| `sec_hal_link_context` |83c44b/81ecd0 address/type byte ABI known; record-state and source-update chronology still required. |
| `sec_hal_pair_reply` |83c6bf/83c677/83c693/83c6d5/83c6a9 for6..10; reject-only candidate does not qualify physical-window accept. |
| `sec_hal_resolved_identity` |83c867/8200a4 resolver known; raw/public/static/RPA normalization and current identity/context composition not yet bound. |
| `sec_port_apply_pairable` |83be69/816350 translates submission result; no actual completion proof. Never fake PAIR_APPLIED. |
| `sec_port_authenticate` |83c64d/81e0a4 ignores internal request result; require fresh qualified completion, never infer success from0. |

## Budget and release limit

Core+queue remains10185 allocated flash bytes,600 queue BSS and2108 state bytes.
Keeping every review-only candidate adds798 flash bytes and **zero private BSS**,
for10983 flash bytes before remaining actual bindings/alignment/veneers. Nominal
room is845 of11828 append bytes; private state+queue2708/3008 leaves300 bytes for
all other port storage. These are partial allocated-section sums, **not a fit or
final-link approval**. Candidate APP/source guard and native-call externs are13
additional deliberately unresolved symbols. `prepare.py` checks the original33
are still unresolved and records exact hashes, M0 instructions and ABI fixtures.

Phone-placement1337 plus lift restoration remains [PLACEMENT.md](PLACEMENT.md),
not a new implemented protocol. No full image, live calls, device tests, production
source or Android changes. Hardware/independent recovery remain unverified;
`hardware_bound=false`, `flash_ready=false`, approved custom image count0.

The selected nonradio ledger is11095 flash bytes, including the112-byte stock17
object once, with733 nominal bytes left before remaining bindings/placement.
The alignment fix and45 actual-code/compiled-wrapper cases are documented in
[STOCK17-BINDINGS.md](STOCK17-BINDINGS.md). Baseline figures above remain useful
comparison measurements, not the selected total.
