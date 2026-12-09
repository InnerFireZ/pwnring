# Qualified stock17 GATT source ports

Both C files use `PWNRING_SELECT_STOCK17_GATT_ABI`. Runtime agent owns integrating
them and verifying the FINAL object. No image, hook installation or BLE activation
is performed by these files. The source proof targets stock17 application wrappers
and the measured current R11C_1304 controller, not future-unit compatibility.

| Port | Stock17 Thumb entry | Actual current target | Proof |
| --- | --- | --- | --- |
|runtime_server_send|83c0d3, selector3108|8216a8|gatt-send-checks.json,11 cases|
|runtime_server_register|83c009, selector3102|820b30/820b54/821588|gatt-register-checks.json,14 cases|

Checks execute the compiled port, stock17 wrapper, captured ROM4926 marshaler,
current dispatcher and native return/output-byte handling. Inputs, SP, saved
registers and unrelated native state are preserved. Receipts pin all sources and
code captures; RAM is synthetic and external-call substitutes are explicit.

Native8216a8 validates connection, MTU-3, native credits and service bounds. It
allocates/copies caller bytes to a distinct native buffer **before**8113dc. Nonzero
submission returns1, consumes one credit and transfers native-buffer ownership;
rejection frees the buffer and returns0. Allocation failure returns0. The caller's
keyboard report storage can therefore be reused after return. This is acceptance,
not remote reception or completion. Connection validator, allocation/copy,
submission/free and logger are substituted boundaries.

`check_native_submit.py` extends the proof through actual v17 function8113dc.
That function requires header headroom>=22, creates message104 and calls813b50.
Four compiled/native cases qualify that guard and native rejection/free behavior.
The older send fixture's synthetic headroom5 was behind its explicitly modeled
8113dc boundary; it is not a valid accepted input to the now-measured lower body.
Actual headroom-global initialization is still separate. New acceptance boundary
is813b50; neither measured submit function checks CCCD before that call.

Native service registration retains the attribute pointer, byte size and three
callbacks in a28-byte native record. Keep attribute storage alive. Registration
can return1 while activation is deferred. Actual821588 builds temporary12-byte
descriptors, calls811a58 and frees them. Request/allocation failure may return0
**after appending the persistent record/count**; do not blindly retry. Private
runtime storage remains allocated. Client CCCD subscription is still required
before keyboard reports. The lower registration request, native heap operations,
divide, init-ready result, built-in setup and logging are explicit substitutes.

Native server_init821518 allocates28 bytes per service. Requested5 reserves five
custom services plus two if207484 enables built-ins. HID needs requested6, costing
28 additional native heap bytes. Exact stock17 argument patch for the eventual
candidate:82d7f6 `0520` → `0620` (MOVS R0,#5 → #6), before stock registrations.
This worker has not applied that image patch. Include full boot/heap/fit proof.
Allocation failure leaves pointer2077a8 null while capacity2077a2 is already set;
the native void init return is not a reliable allocation-success predicate.

General callback3104/native82157c writes stock-owned2077ac without ownership
checks, even for null. Preserve original82d065; these ports need no replacement.

UART service209be7 comes from82dc78's return (ff on rejection). Stock UART CCCD
callback82dc5a only logs, without a subscription cache, and native8216a8 checks no
CCCD. Direct runtime_notify therefore still needs actual lower8113dc subscription
qualification or a fresh per-link UART CCCD producer preserving stock behavior.
Lifecycle queued exact813b50/256 next; the lossy stock queue is not a substitute.

No phone actions or firmware image; `flash_ready=false`. Hardware-tool availability
is not a prerequisite for offline source integration.

## Local v18 and ordinary UART subscription metadata

Actual813b50 checks native stack readiness and queues a descriptor through810204;
it does not inspect a connection's CCCD. `check_notify_queue.py` executes the
actual16-byte UART frontend, native payload copy,104 formatting and813b50 queue
acceptance/return in four cases. Queue processing and native cleanup internals
remain explicit external boundaries. This does not qualify a subscription gate.

Runtime owner reserved8 bytes at20ead4..20eadc for UART metadata, separately from
keyboard allocation. `uart_notify_state.h/.c` provides a provider-ready guarded
port plus ordinary update/read functions against **explicit supplied** source and
current tokens/connection/service. Only attr5/bits1 enables notification; disable
and unsupported CCCD bits disable it, and mismatched supplied snapshots leave
newer metadata untouched. The caller serializes its snapshot and access. Cold boot
must zero these8 bytes before publishing the private-provider ready cookie.

`check_uart_notify_state.py` passes ASan/UBSan host assertions and ARMv6-M compile,
including provider-ready metadata access while the keyboard remains unallocated.
No four-argument native callback invents a source token. No native callback hook,
source-token origin, lifecycle ordering or authentication behavior is qualified.
The original UART CCCD slot844fdc contains82dc5b in the pinned stock17 application;
any eventual notification adapter must preserve that behavior and receive an
already qualified source token. This missing producer hookup is the exact blocker
to claiming a complete runtime_notify binding from currently captured code.

No further device calls or alternate analysis of the blocked lifecycle task were
performed. Both original GATT binding/proof files stayed frozen for integration.
