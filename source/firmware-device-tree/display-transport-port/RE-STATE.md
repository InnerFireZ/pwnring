# Notification consumer continuation — 25 November 2026

Offline stock17 work only. Root owns the phone and user-controlled touch tests;
this worker made no phone/radio/Android/runtime edits. No image or activation.
`flash_ready=false`; `runtime_notify` remains unbound.

Artifact: original read-only RT11C_1.00.17_251215.bin, SHA256
`2d0f480efde36a17bdd1896020fff2a4f2b3105da72077b1d0b9664a29aaf1c2`.
These are stock17 application addresses, not translated current stock12 ROM
addresses. The existing fixture loader initializes the pinned application and RAM;
Unicorn executes actual Thumb instructions with labeled external substitutes.
No REA context was opened or changed.

## Proven consumer and scheduling behavior

- `82df9c` clears scheduled byte `209c20`, then drains UART16 before OTA.
  UART read/write/data are `209c22/209c24/209c26`, wrapping at128 entries.
  OTA metadata is `20a428`: read/write u16 at0/2, eight lengths at4..11,
  data-pointer word at12; payload stride182, wrapping at8 entries.
- UART submission `82defc` and OTA submission `82db9c` must return exactly1.
  Success advances the relevant read cursor and clears shared retry byte
  `209c21`. It does not erase payload bytes or establish controller copying,
  buffer release, remote reception, or application delivery.
- Failure with retry below20 calls ROM `13146` with argument20 and increments
  retry. UART then proceeds to OTA; OTA then returns. At retry20 or above,
  failure discards the relevant pending queue by setting read equal to write.
  Both queues share the counter: UART can consume OTA's retry budget, and OTA
  success can reset UART's retry budget. Delay units/context remain unproven.
- `82df16` sets scheduled=1 **before** APP IO enqueue `826898`, with message
  `(type:u16=14, subtype:u16=13)`. Modeled enqueue rejection leaves the flag1.
  A subsequent enqueue wake and the pending-queue probe are then suppressed.
  This demonstrates no local rejection recovery in these helpers; it does not
  prove that a live queue failure happened or exclude recovery elsewhere.
- `82df36` posts that same IO message when scheduled=0 and either queue is
  nonempty. It does not set scheduled; repeated probes can post repeatedly.
  Generic server callback `82d064`, with service argumentff, event byte0=1
  and u16 at event+8 equal0, reaches this probe. Nonzero event+8 skips it.
  This is an exact branch/schema observation, not a delivery-ACK qualification.
- `82e048` passes UART+2/2052 to ROM zero helper `3f914`; it leaves both
  scheduled and retry bytes untouched. It clears16 bytes of OTA metadata and
  uses actual getter `82e4f8` to store fixed data pointer `20a96c`. The OTA
  payload bytes are untouched. Zero-helper behavior was explicitly modeled.

## Verification

`/usr/bin/python3.13 analysis/r11c-1304-stock/display-transport-port/check_notify_consumer.py`

**26 new cases pass:**15 consumer,6 scheduler,3 callback-probe,2 reset. They check
wrap, exact success value, retry boundaries, cross-queue effects, rejected wake,
pending/empty/coalesced probes, callback controls, reset bounds, immutable packet
data, caller stack and saved-register preservation. Receipt:
`notify-consumer-checks.json`. Instruction evidence: `notify-consumer-disassembly.txt`.

Substitutions: the two server submissions and APP enqueue result; ROM delay,
zero helper and log. No elapsed-time, concurrency or hardware behavior inferred.
The older28 cases in `native-transport-checks.json` were not rerun because their
script and dependencies were unchanged by this chunk.

## Remaining gates and next action

No production binding is justified. Trace lower `83c0d2`/selector3108 to establish
copy/acceptance/completion and credit ownership, using actual current guarded
captures where required. Then qualify connection/subscription lifetime, task/ISR
and concurrent producer ownership, APP enqueue failure recovery and reconnect
reset/old-queue handling. The shared lossy queues cannot be treated as reliable
custom notification acceptance merely by testing capacity before enqueue.

Do not bind direct stock queue globals, claim a delivery ACK, alter runtime-port,
or interrupt the root's phone test. Existing LCD FIFO/physical display and updater
recovery gates remain open independently.

## Second resumed chunk: task route and callback boundary

**11 additional actual-Thumb cases pass** in `check_notify_task_route.py`, receipt
`notify-task-route-checks.json`. The26 consumer checks remain unchanged. Only the
new task-route suite was rerun for this chunk.

The verified APP loop's event2 branch `826854..82687c` receives one eight-byte IO
message via ROM `12f32` with wait0, then calls `82cfd6`. Type14 routes to `82d1f6`;
its actual inline switch and thunk `83e8fc` route subtype13 to `82df9c`. The entire
instruction path executes in the new fixture. This qualifies the application-task
consumer path; RTOS queue delivery and actual scheduling remain modeled. Missing
IO data and unrelated type17 messages do not clear the scheduled flag.

Actual wake wrapper `826898` first sends the IO message via ROM `12ed6`, then sends
event2 to the event queue. Either rejection returns0. If only event send fails,
the IO message remains queued. A later explicitly supplied event2 reaches the
drain and clears scheduled. This demonstrates a possible recovery path, **not**
a guaranteed later event or live eventual-progress proof. If the IO send failed,
there is no drain message; generic callback/probe remains suppressed by the flag1.

Native initialization `82d8c4` loads callback `82d065` and calls `83c060`. Executing
both proves callback registration uses **selector3104**, not3204. The copied SDK
`profile_server.h` calls event1 `PROFILE_EVT_SEND_DATA_COMPLETE` and lists credits,
connection, service, attribute and cause. Input-read instrumentation proves actual
application callback `82d064` with serviceff reads only event byte0 and halfword+8
on this branch. Changing all bytes1..7 does not affect its wake decision. Thus it
does not validate callback credit/connection/service/attribute before probing.
The lower producer's actual field ABI/lifetime and completion ownership are still
unread; the SDK header alone does not qualify them or establish remote delivery.

**Correction to the older checkpoint:** `83c0d2` calls **selector3108**, not3208.
Its literal load resolves to `83c214 = 3101`, then adds7. `83c218 = 3201` belongs
to other wrappers. Two actual-instruction ABI cases confirm3108 and prove the
wrapper returns the output byte written by SystemCall, independently of its R0
return. No lower controller behavior was substituted into a hardware claim.

Next exact blocker: the actual active dispatcher targets and code bodies for
selectors3104/3108, and the producer that invokes the registered general callback,
are not qualified by these application bytes. Need evidence-backed guarded current
captures of those resolved edges when root releases the phone. No address was
guessed, no broad ROM scan performed, and no runtime binding added. Instruction
evidence is `notify-task-route-disassembly.txt`.

## Exact next current-unit read — transport dispatcher

The next required page is now derived: **81be00/256, read twice**. Current captured
dispatcher instructions take selector3104 to unread81be00 through branch81ba56,
and3108 to unread81be4c through81ba78. Both fall in that one page. These are
dispatcher argument adapters, not yet resolved lower service function entries.

`server-capture-request.json` records the pinned existing pages, both measured
instruction traces and retained current-unit guards. Reproduce with:

`/usr/bin/python3.13 analysis/r11c-1304-stock/display-transport-port/plan_server_capture.py`

It verifies each existing page's saved hash and length, checks that the512-byte
active dispatcher is exactly the two third-capture pages combined, verifies the
last saved API pointer81b8a9 and stops before each unread instruction. No live
controller API executes. No full suite was rerun for this planning chunk.

Lifecycle agent owns the helper plan and received this exact range. Preserve its
stock12/MAC/HW pins, twice matching826400/256 and4b00/256 guards,2016ac/4 pointer
guard, and CCCD restoration. Standalone transport plan has8 C0 reads,13 total
operations if the existing five control operations are unchanged. Existing v13
is separate; this worker did not edit, rebuild, install or run any helper.

After the page arrives, require its repeated match, then execute the two measured
routes with only that new page added and derive the next lower call targets from
actual instructions. No SDK address translation, arbitrary RAM/key reads or new
safe transport binding is justified yet. Root and lifecycle agent were informed.

## Actual v14: native GATT targets resolved

Root's live capture and lifecycle's independent verifier agree:17 successful
operations, twice matching current81be00/256, original UART restoration ACK.
Trace SHA256 `c4abad018ca5c57fb975705d0c3945ed1bcb38bab57dc99a275db013c1c469ac`;
page SHA256 `51dc4148c8838755272a5b9efeb323af24cd6f0b3c94adcdd6f6f83144b5fa93`.

Measured current dispatcher instructions now resolve:

| Selector | Actual native target | Proven adapter ABI |
| --- | --- | --- |
|3104|82157c|General callback pointer in R0, no adapter validation|
|3108|8216a8|conn:u8, service:u8, attr:u16, data:pointer in R0..R3; len:u16 and kind:u8 on stack|
|3102|820b30|out-service:pointer, attrs:pointer, size:u16, read-callback in R0..R3; write/CCCD callbacks on stack|

3102 is the actual service-add API needed by `runtime_server_register`;3104 only
registers the general callback. The3102 route was already present in captured
sixth81bd00 bytes. Six bounded normal/narrowing/null-pointer ABI observations
execute these exact adapters and stop before the unread lower body. They prove
forwarding widths and output-pointer preservation, not lower acceptance or copy.

Next exact reads, already handed to lifecycle's combined v15 plan:

- 82157c/256: actual3104 lower body, BL at81be02.
- 8216a8/256: actual3108 lower body, BL at81be62.
- 820b30/256: actual3102 lower body, BL at81bdd6.
- 81bbd4/64: shared return reached by3102 branch81bdda and3108 branch81be66.
- 81c416/32: common exit reached by3104 branch81be06.

The last two close actual output/return handling in the same capture round rather
than assuming it. Request/provenance/ABI data: `server-lower-capture-request.json`;
reproduce with `plan_server_lower_capture.py`. Existing stock12 identity and
anchor/API/CCCD guards remain unchanged. No broad suite rerun, phone action,
runtime edit or production binding. This evidence request is independent of
hardware recovery-tool availability; the lower transport instructions themselves
are still missing. Continue implementation from actual returned bytes.

## v15/v16: two source bindings delivered to runtime

Actual current native send and registration contracts are now source-qualified.
`stock17_gatt.c` supplies runtime_server_send; `stock17_gatt_register.c` supplies
runtime_server_register. `GATT-BINDINGS.md` gives exact code paths, source semantics,
ownership, capacity patch and remaining limits. Runtime agent acknowledged both
and is integrating them with FINAL-object checks. Freeze both C files and
`check_gatt_send.py`/`check_gatt_register.py` during that integration.

The proofs execute compiled ports through original stock17 wrappers and captured
ROM SystemCall/current dispatcher/native functions:11 send cases and14 registration,
capacity and general-callback cases. Send copies the caller data before submission
and returns native acceptance; registration retains persistent attributes/callbacks
and may append even when an activation failure returns0. Async completion and
physical HID delivery are not inferred.

Actual init821518 reserves28 bytes per service. Source candidate must change
stock17 argument82d7f6 from5 to6 for the extra custom HID service (+28 native heap
bytes), independently of the native optional+2 slots. No image patch by this worker.

Direct runtime_notify remains separate: UART CCCD82dc5a only logs, with no cached
subscription, and8216a8 has no CCCD check. Lifecycle included actual8113dc code in
the next guarded plan to qualify lower subscription enforcement. No arbitrary RAM
or phone action was performed. No firmware image/activation; flash_ready=false.

## Actual v17 submission boundary

Native8113dc is now captured and executed in `check_native_submit.py` through the
compiled send port. It requires a non-null buffer and header headroom>=22, formats
message104 and calls813b50(buffer,0). Four cases pass: headroom rejection/free,
accepted queue, rejected queue/free and nonzero queue acceptance. The older frozen
send proof's synthetic offset5 was behind an explicit8113dc substitute; its
caller-buffer copy conclusion remains valid, but that offset is not a valid
accepted input to the real lower function. New acceptance boundary is813b50.

No CCCD check exists in8113dc. Exact next813b50/256, derived BL811416, was sent to
lifecycle for the combined next helper. Runtime received the independent proof;
the files it froze for integration were not modified. No notify binding yet.

## Local v18: queue acceptance and UART metadata API

Already captured813b50 was used only for ordinary outgoing-notification behavior.
It checks stack readiness and queues a descriptor, with no CCCD inspection.
`notify-queue-checks.json` has four actual UART16/copied104/native enqueue cases;
the next queue-processing/cleanup internals remain explicit substitutes.

Runtime reserved8 metadata bytes20ead4..20eadc. `uart_notify_state.h/.c` and
`check_uart_notify_state.py` implement/test update/read against explicitly supplied
source/current tokens, current connection/service and UART CCCD attr5. The port
requires provider-ready cookie and works independently of keyboard allocation.
Host ASan/UBSan and ARMv6-M compile pass; boot must cold-zero the8-byte reservation.
Runtime received the concrete API for owned storage/event integration.

The native CCCD producer hookup is NOT qualified, and no four-argument callback
guesses a token. Hence runtime_notify remains an honest integration gate until an
already-qualified token accompanies the UART subscription update. No new device
operation, lifecycle/epoch/authentication analysis or workaround of the separately
blocked task was attempted. Both original GATT source/proof files remain frozen.
