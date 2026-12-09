# Seventeenth capture — full native connection lifecycle executed

Independent v17 verifier/self-check PASS17ops/12 exact repeated reads, fixed
identity/anchor/current-pointer and UART restore ACK0. Real512B reads were531–584ms
under unchanged5s op timeout. All source/APK/trace/samples archived seventeenth-pass-source/.
No worker phone action, radio operation, image, activation or firmware write.

Actual81f620 first returns an existing nonzero-flag record with matching16bit
handle without resetting it. Otherwise it selects a zero-flag slot (stride56),
sets handle+20, flag+0=1, connectionID+3=slot index, connectionState+1=0, byte+44=ff.
There is no generation field or allocation-instance cookie in this path.

Actual source12f dispatcher81f81c->81fa38 calls81f700 with original handle/cause.
The successful12e path81fa50 also calls81f700. Actual81f700 emits CONNECT0 while
old record flag/state2/peer/handle remain; then optional record timer+52 is freed
and actual81fbcc zeroes all56bytes through ROM memset before returning. Source12f
calls controller ACK813478 after that clear. Source73->81fb74 is a D0 report
callback, NOT the earlier candidate disconnect producer.

check_native_connection_lifecycle.py executes on one persistent synthetic unit:
actual12a allocation->CONNECT1->12c record update->CONNECT2->AUTH8 STARTED/COMPLETE
->12f DISCONNECT0->zero56->same-handle allocation for another peer. Source
dispatchers, lookup, allocator, AUTH/CONNECT producers, constructors, emitter and
cleanup all execute. RAM/packets, B0/logger/copy/zero, controller acceptance/ACK and
preceding vendor814460 are explicit substitutions. Hook cleanup in shared run()
now removes its own Unicorn hook so successive native calls do not duplicate it;
the state-delivery multi-call fixture still passes.

Retained peerA AUTH source manually dispatched after peerB takes the same handle
still emits successful AUTH5 for connection0. This demonstrates absent source
peer/epoch validation at that boundary; it does not show that the live producer
admits the interleaving. Original source metadata must be captured before the
815a4c asynchronous pointer hop; later record queries cannot replace that origin.

## Revised v18 ready, NOT installed by this worker

One shared exact code block813afc/512 follows actual registration BL816434 and
covers transport submit813b50 (actual BL811416), plus neighbor813c00. Root added
29c/64 ROM reset veneer from exact stock17 activation BL82e518; READ ONLY, never
invoke reset. Same3 guards;15 ops/10 C0 reads/160 packet mutations rejected.
Revised APK SHA15cf982bea632be81298a5f0e5cf719924b04fc0e3de92a20812e4b967c57a2f.
Earlier unlaunched v18 SHA1d43df... is preserved eighteenth-superseded-unlaunched. verify_eighteenth.py checks only the revised plan.
Root performs phone capture. No hardware/recovery proof or firmware write;
flash_ready=false. All work targets current R11C_1304; old-ring work deferred/offline.

---

# Sixteenth capture — actual CONNECT source mutation/callback order

Independent verifier/self-check PASS:19 successful operations,14 exact repeated
reads, identity/anchor/current-pointer gates and UART restore ACK0. All v16 source,
APK, trace and samples archived sixteenth-pass-source/. No worker phone action.

Current source dispatcher81f81c maps source12a->81f96c and12c->81f8ac; source127
calls81fa78 and73 calls81fb74. connection-source-routes.json preserves14 specific
source routes; these source-command numbers are not public IO message subtypes.

Source12c first looks up original payload+2 handle using actual81f784. Success
(cause payload+0==0) writes native record connection state+1=2, handle+0x14,
peer+0xd from payload+0xf, peer type+0xc from payload+0xe and connection parameters,
BEFORE invoking CONNECT2 constructor816114 at81f926. Failure emits CONNECT0 at
81f942 while the record is still allocated/populated, then calls cleanup81fbcc.

Source12a looks up payload+8 handle; if absent it can allocate through81f620 and
copy peer/type. Its existing-record path emits CONNECT1 at81fa18 before controller
acceptance81326e. Native record flag+0 and connection state+1 are distinct bytes;
nonzero flag alone does not prove CONNECTED2. Old native record contents can remain
populated during CONNECT1/CONNECT0, so callback state is an authoritative lifecycle
transition and cannot be replaced with an active-flag query.

Actual native dispatcher, source handlers, handle lookup, CONNECT constructor and
B0 callback path execute in check_native_connection_source.py. Its failure cleanup
and controller acceptance remain explicit substitutions until the next code capture.

## Next fixed helper v17 ready

SHA8c02bc1fca3f3741268b797171ef22e0baa04644ac37cf78ce8be0fc0455d2eb.
17 operations;12 exact C0 reads;192 packet mutations rejected. Same anchors plus
81f620/512 (actual allocator),81fa78/512 (actual source127/source73/cleanup),
8113dc/512 (transport's actual lower submission). Prior actual256-byte read max847ms;
512bytes requires37 response fragments, with unchanged5s op/120s overall bounds.
Java request length/assembly already accepts32-bit length and bounded14-byte packets;
no arbitrary length option or RAM/key range is introduced. verify_seventeenth.py
is pinned to this plan. Root handles the phone and may stop on any failed read.
No image, activation, hardware test or firmware write; flash_ready=false.

---

# Fifteenth capture — actual AUTH source and validator qualified

Root capture and independent verify_fifteenth.py PASS:25 successful operations,
20 exact repeated reads, fixed current-unit identity/guards and original UART CCCD
restore ACK0. All v15 source/APK/trace/samples archived fifteenth-pass-source/.
This worker performed no phone/ADB/radio action. Root now owns a user-controlled
touch test; do not interrupt it with any helper installation or capture.

## Qualified current native AUTH chain

Actual source command8:81dd18->81d9bc reads source payload+0x10 handle and invokes
actual81f784. That validator loops count byte207781/table pointer207784/stride0x38,
accepts nonzero record byte0 and matchingu16 handle atrecord+0x14, returns record.
It does not compare peer, require record flag==1, or carry a source generation.

Source8/state3 clears record+4 before actual AUTH5 STARTED0/cause0 is emitted using
record+3 connection ID. State4 emits AUTH5 COMPLETE1/cause0. State5 emits
COMPLETE1/source cause; if source cause was0 it writes5ed back to source payload+0xc
before emission. Device capability feature bit is0 in these bounded cases, so no
stored-property branch or key object is touched. Source124 recognized failure
causes5e6/5e3/5ef/5e7 use original source payload+0 handle, same actual validator,
and emit AUTH5 COMPLETE1/nonzero cause only on a match.

check_native_auth_source.py now executes all these source/validator/constructor/
emitter instructions. Only callback/logger and RAM are synthetic. Record flag0
and mismatched handle reject; flag2 still matches. A synthetic changed-peer,
same-handle record produces identical successful AUTH5 bytes. This establishes
absence of a peer/generation check in these code paths; it does not establish
that live native source processing permits that stale interleaving.

## Remaining connection-origin proof

Actual source dispatcher81f81c is adjacent to the newly captured validator. Its
prefix and direct BL81f870->81f96c are captured, but the remaining branch/literal
pool81f884..81f8a8 and called handlers are not. Two contiguous exact blocks
81f884/256 and81f984/256 complete the dispatcher and first native connection
handlers. Need record allocation/invalidation plus original source chronology to
qualify source epochs; current callback-time peer/handle cannot replace that fact.
The prepared runtime can continue offline integration while this remains explicit.

## v16 built for after root's touch test

SHA10d2e9a69669b5d4342bd89c3461db5424a82029c7e9f4ff8c12f870e0f749d7.
19 total operations;14 fixed C0 reads,224 packet mutations rejected. Same guards
826400/256,4b00/256,2016ac/4 plus81f884/256,81f984/256,821518/100,82167c/44.
Transport ranges are exact server-capacity/init and callback-registration
continuation gaps, independent of the connection source question. verify_sixteenth.py
is pinned to this plan. No worker phone action; no image, activation or flash.
flash_ready=false. Physical hardware/recovery questions remain separately recorded.

---

# Fourteenth capture — actual AUTH producer located

Root collected **17 operations**; all17 successful,12 exact fixed reads,
repeat matching and original CCCD0100 restore ACK. Trace SHA
c4abad018ca5c57fb975705d0c3945ed1bcb38bab57dc99a275db013c1c469ac.
Independent verify_fourteenth.py and its7 corruption cases PASS. Source/APK/code
samples archived stock-code-probe/fourteenth-pass-source/. No worker phone action.

Actual source8 reaches81d9bc. It reads original payload+0x10 source handle and
calls81f784, then tests payload+7 source state. Native source state3 clears
record+4 and emits AUTH5 STARTED0/cause0 using connection ID atrecord+3. States4/5
reach actual AUTH constructor816094 at81da70 with COMPLETE1 and source-derived
cause (state5 has a zero-cause correction). Other source-state paths call native
stored-property functions; no live properties/keys are read by this work. Function
continuation and literal pool81db38.. are not yet captured; no unmeasured bytes
are substituted or guessed. Next81dabc/256 supplies them.

Combining the final two bytes of13's81dd18 page with the first two bytes of14's
81de18 page decodes exact BL81de16->816094. Complete source124 handler81dde4
accepts only causes5e6/5e3/5ef/5e7, looks up the original source handle through
81f784, and emits AUTH5 COMPLETE1 with that nonzero cause only when lookup succeeds.
The actual source dispatcher/filters/constructor/emitter all execute in
check_native_auth_source.py; only validator81f784, RAM, callback/logger are modeled.
Its receipt is native-auth-source-checks.json. This proves the failure-producer
chain and payload shape, not validator semantics or source-instance freshness.

Next exact81f784/256 closes that validator body and captures the adjacent current
source dispatcher81f81c prefix. Native CONNECT2 source generation has not been
identified yet. Do not equate AUTH source state4's completion event with fresh
current encryption or relabel these source-command numbers as public IO subtypes.

## Prepared next helper v15

APK SHA f88ab937819e3e05041f78e4ca64ec345a954cd073ab3947ba97d8e50529e09b.
25 total operations;20 C0 reads of10 exact ranges twice;320 packet mutations rejected.
Same guards826400/256,4b00/256,2016ac/4 plus81dabc/256,81f784/256,
82157c/256,8216a8/256,820b30/256,81bbd4/64,81c416/32. Three GATT bodies and two
exact return tails came from transport worker's actual3102/3104/3108 dispatch edges.
Root handles phone; verify_fifteenth.py checks/extracts only that fixed plan.
No firmware image, actual hardware test or activation; flash_ready=false.

---

# Resumed offline checkpoint — 2026-11-25

Root owns the current user-controlled touch diagnosis. This worker performed no
phone/ADB/radio action and leaves guarded helper v13 built but uncaptured.
All controller bindings remain disabled; no image or activation, `flash_ready=false`.

## New bounded fact: native state delivery is not retried

Five integrated actual-captured-ARM cases execute state constructor816154 ->
8161c0 -> emitter81622c using the existing hash-pinned eighth captures. With
current20775c=1 and previous20775d=0, direct delivery works when a callback exists.
With no callback, failed IO queue submission, or failed event-queue wakeup, native
8161b0 still advances previous20775d to1. Installing the callback afterward or
calling again with unchanged current state produces no callback/queue retry.
Successful queue submission remains submission only; consumer delivery is modeled.

Receipt: `native-state-delivery-checks.json`; runnable fixture:
`/usr/bin/python3.13 analysis/r11c-1304-stock/platform-port/hal-check/check_native_state_delivery.py`.
Synthetic substitutions are queue-send results, callback, RAM and logger; no live
queue-full event or actual event-loss rate was observed. This is a stock delivery
contract, not proof of a live exploit or current-unit failure.

Implication: boot callback installation/legacy-queue drain must precede the native
state transition, or activation must independently qualify current state and prove
synchronization. A repeated unchanged-state call cannot supply a missed fresh
ready receipt. Do not infer readiness from the native previous-state snapshot.
CONNECT2/AUTH5 origin, source instance, and global ordering remain unproven.

## Next required capture remains v13

No helper rebuild is needed. APK SHA remains
9f747c1d20a52f46276e07745fc25d3fee2fff0a307accc1604f10d214698c1b.
Read exact guarded anchors826400/256,4b00/256,2016ac/4 and code81d314/256,
81dd18/256 twice each;15 total operations including CCCD handling. Root may run it
only when the phone is free after the current touch diagnosis. Verify identity,
repeated bytes, active API pointer, terminal receipt and CCCD restoration, then
archive samples and follow actual branch/call edges. Keep source-command values
separate from public T_IO_MSG subtypes; stop at unread instructions. No arbitrary
RAM, key/bond reads, pairing configuration writes, OTA or firmware writes.

---

# Session restart handoff — current state

Stop here for the user-requested session restart. No new tracing chunk, phone action, firmware image, or activation was started for this handoff. All actual controller/radio bindings remain disabled and `flash_ready=false`. No REA context is open.

## Resume at this exact next step

**Guarded helper version13 is already built/signed and checked. Do not rebuild or repeat earlier captures.**

- APK: `analysis/r11c-1304-stock/stock-code-probe/pwnring-stock-code-probe.apk`
- SHA256: **9f747c1d20a52f46276e07745fc25d3fee2fff0a307accc1604f10d214698c1b**
- Receipt: `stock-code-probe/thirteenth-build-report.json`
- Exact ranges:826400/256 stock anchor,4b00/256 dispatcher literal,2016ac/4 active API pointer; then **81d314/256** and **81dd18/256**.
- Each range twice:10 C0 reads,15 expected total operations. All160 packet mutations rejected; stock12/HW/MAC pins, twice-matching gates and CCCD restoration unchanged.
- Last verified live capture is **twelfth**: `stock-code-probe/twelfth-live-read-checks.json`, including81f398/256. No thirteenth capture has been received or analyzed by this agent. APK installation/phone interaction belongs to root; this agent built only.
- Version12 source/APK/trace/samples are preserved in `stock-code-probe/twelfth-pass-source/` with hashes; earlier versions have their corresponding snapshot folders.

When the user resumes and root can use the phone, root may perform the already prepared v13 fixed read-only capture. Then this agent should analyze the two new current handler bodies. If root already acquired a thirteenth capture during the restart, verify its receipt and hashes first instead of repeating it. Do not read or write arbitrary RAM, pairing configuration, bond/key material, or firmware.

## Exact current proof boundary

Current stock task826804 is created through82687e with Thumb entry826805. Non-IO branch82685c calls83bea0, selector107; the current measured dispatcher selects815db0. That handler pops an original native source pointer from207730, preserves extension callback20772c, calls common815b6a then second81f298 synchronously, and conditionally releases via810e48. Registered callback815a4c originally queues that source pointer unchanged and event1; it does not compute GAP state. Pointer-queue failure releases the source; wakeup failure leaves the already queued source owned by the queue.

The complete current81f298 source-command dispatcher is mapped with actual80e768 switch-thunk bytes. **513 command routes and21 release-result cases pass offline.** Focused current target81d314 receives source commands132/134/136/167/182. Focused current target81dd18 receives8/12/15/17/19/1b/1e/1f/100/124/125/1b8/1b9/1bb. These are original source-command values, not public T_IO_MSG subtypes. Authentication/connection roles are still hypotheses until the v13 bodies verify them.

Current constructors are independently proven: AUTH5=816094, parameter-update3=8160d4, CONNECT2=816114. Each serializes register inputs into eight bytes `(type:u16=0, subtype:u16, conn:u8, state/status:u8, cause/status:u16)`, with no handle/epoch/source-instance validation. Emitter81622c directly invokes B0 at816290 when mode207455 is zero. R1 points to a stack word containing the message pointer: **dereference once and copy8 bytes before returning**. Both pointers are temporary; callback return is ignored. The old callback82d002 ignores B0, so correct stock forwarding remains mandatory.

## Unclosed gate — do not infer freshness

The native source-handler bodies must establish original source handle/instance validation, source-state mutation order, CONNECT2/AUTH5 chronology, and old-source invalidation across disconnect or handle reuse. A copied packet, atomic queue or current peer/handle lookup does not establish that already-computed source data belongs to the newest connection. Application-task dispatch is verified for this path; a universal BT-task/non-ISR or single-producer claim is **not** proven. No SDK address translation is accepted as a binding.

Also keep boot activation/legacy queue draining, overflow-safe stock forwarding, private RAM ownership/zero-init, full linked-image fit/stack/veneers, and updater/recovery gates separate. Parent/runtime/readiness agents own those other scopes.

## Important retained ABI facts

- Stock-owned words:20772c extension callback,207730 source pointer queue,207734 event queue,207768 native LE callback,20de14 public LE callback,209c10 UART callback. Do not use them for custom state.
- Native handle getter81ed08 returns record+14 handle only for record state1, otherwiseffff. Raw peer getter81ecd0 accepts any nonzero record state. Peer+handle is not a unique reconnect epoch.
- gap_start_bt_stack/selector100 returns bool1/0, not a GAP cause. Native startup816404 ignores internal pointer-queue creation result and returns registration813afc result; true is not allocation or completion proof.
- Authenticate81e0a4 ignores its internal request result before returning0. Require fresh authentication completion for the same proven instance.
- Resolver8200a4 and stored-level81d934 outputs are byte-wide; guarded enum staging still validates/copies safely. Stored strength is not current encryption proof.
- Common source command5 successful registration copies the local address and invokes stock pairability application816350. This command5 is distinct from T_IO_MSG AUTH5. No custom radio application was added.

## Reusable evidence and tests

`hal-map.json` is the consolidated address/ABI/ownership map. `native-source-dispatch-checks.json` is the full latest route table; `twelfth-disassembly.txt` preserves the current continuation. Other focused receipts are `native-source-callback-checks.json`(8 cases), `native-gap-dispatch-checks.json`(13), `native-constructor-checks.json`(9 plus a synthetic freshness-insufficiency example), `app-gap-task-checks.json`, `native-producer-checks.json`(21), and `native-security-output-checks.json`(14). Test scripts are in this folder and use actual captured Thumb instructions with explicit offline external-call substitutions, not live hardware.

Run focused scripts with `/usr/bin/python3.13`. Native sources/captures are hash-pinned by the fixture loader in `check_native_producer.py`; stop before unread instructions. Keep modifications in `platform-port/` and the explicitly owned guarded probe plan/snapshots. Runtime production edits belong to the other agent. No agents should use REA concurrently without coordinating ownership.

---

# Ninth capture: constructors and independent task-path checkpoint

The parent verified thirteen successful read operations and the four ranges repeated exactly, including the new192-byte block at816094. This agent performed offline analysis only. No helper change after capture, phone action, production binding, or firmware image. `flash_ready=false`; no REA context is open.

## Constructors verified

| Entry | Subtype | Schema role |
| --- | --- | --- |
| 816094 | 5 | Authentication state |
| 8160d4 | 3 | Connection parameter update |
| 816114 | 2 | Connection state |

All three construct the same eight-byte little-endian form: `type:u16=0`, `subtype:u16`, `conn_id:u8`, `state_or_status:u8`, `cause_or_status:u16`. Inputs are R0/R1/R2, truncated to8/8/16 bits by STRB/STRH. Each independently calls actual emitter81622c. The layouts match the primary gap_msg.h structures.

**They do not validate source identity or order.** There is no handle, peer, timestamp, transaction token, or epoch in the output. They do not look up a native connection record or enforce CONNECT2 before AUTH5. Nine actual-ARM schema cases pass. A synthetic counterexample supplies identical AUTH5 arguments under two different current handles and produces identical bytes: constructor+copy alone cannot establish original source-instance freshness. This does not prove the real caller permits that interleaving; those callers remain the required evidence.

The previously verified emitter still invokes B0 synchronously at816290. R1 is a pointer to a stack word containing the message pointer. Dereference once and copy8 bytes before returning. Stock callback82d002 ignores B0, so correct stock forwarding remains required. The producer boundary and message lifetime are established; source-event freshness and global ordering are not.

## Independent current task-path lead

Actual stock17 creator82687e calls task-create13468 with entry826805, stack1024 and priority2. In task826804, event2 takes the IO queue branch; other events call **83bea0** at82685c. That wrapper invokes **selector107**, which the measured active controller dispatcher routes to **815db0**.

This establishes an actual current application-task path toward GAP processing, independent of SDK address similarity. **Do not assume the state producer runs on a BT task.** Primary gap.h also describes app-event dispatch through gap_handle_msg, but the actual native815db0 body must be followed before attributing constructor execution to that task or excluding other contexts. Actual task creation and three event-routing fixtures pass.

A second actual current lead is stack startup: selector100 enters **816404**. Its captured prefix calls810ed0, stores event/IO handles through81eb94, creates an internal four-byte-element queue, and calls813afc. The literal pool beginning816450 is unread, so the callback argument/role passed to813afc remains unknown.

**Next justified primary code ranges:**

- **815db0/256**: actual GAP handler reached by selector107 from the application task; follow source queue and constructor dispatch.
- **816404/128**: complete actual stack-start code/literals and identify the registered callback argument through current instructions.

Neither range relies on translating a SDK function address. Searches of37 current code captures and47 historical code captures found no direct BL caller of AUTH5/CONNECT2 constructors. SDK-only caller leads remain provenance, not proposed current addresses. Independent SDK fingerprints have different local offsets, so no constant address translation is accepted.

## Required ordering proof remains open

Trace actual source callers from original BT/timer data through record/handle validation and state mutation, then show CONNECT2/AUTH5 processing order and native source-event invalidation across disconnect/reuse. A copied immutable packet, current-handle read, atomic queue, or single observed task does not repair an event whose arguments were computed for an older instance.

Activation must precede legacy queue traffic or prove it drained. Stock B0 forwarding must survive custom queue overflow, and callback return status cannot provide backpressure because the emitter ignores it. Keep all production HALs disabled pending these proofs.

## Small contract correction

Primary gap.h declares gap_start_bt_stack as **bool:1 succeeds,0 fails**, rather than a GAP cause/status code. The actual public wrapper forwards that result byte; its fixtures now use0/1. Authentication81e0a4 still ignores its internal request result; its separate status0 remains no completion proof.

The prior security output findings remain: raw address, resolver type and stored-level outputs are byte-wide; stored level is not fresh encryption proof. Guarded staging remains appropriate.

## Evidence

`native-constructor-checks.json`:9 exact schema cases and the synthetic freshness-insufficiency counterexample.

`app-gap-task-checks.json`:actual task creation and3 event branches. `gap-handle-route.json`:selector107->815db0. `stack-start-route.json`:selector100->816404.

Affected prior checks rerun successfully:34 wrapper cases,21 native producer/context cases,14 native security-output cases. `ninth-disassembly.txt` and `hal-map.json` record exact bytes, hashes, ABIs and unresolved gates.

## Tenth capture milestone

Thirteen actual-ARM startup/dispatch cases pass. Native815db0 processes event1 by receiving one four-byte source-buffer pointer from stock queue207730. It preserves optional extension callback20772c; if not consumed, it calls815b6a then81f298 synchronously. It conditionally releases the source through810e48. This establishes actual app-task dispatch/ownership, not yet constructor origin or source-instance freshness.

Native816404's complete literal pool identifies registered callback815a4d, stock source-pointer queue207730, and event handle207734. Queue creation returns a value that this function ignores; its result is the final registration813afc result after the ready check. Thus APItrue proves neither successful internal queue allocation nor fresh stack-ready/authentication completion.

Next exact current code:815a4c/256 (registered source callback),815b4c/256 (common-handler815b6a neighborhood),81f298/256 (second handler). All are current code/literal edges, not SDK translations. Files `native-gap-dispatch-checks.json`, `tenth-disassembly.txt` and updated `hal-map.json` preserve evidence. Production bindings and epoch gate remain closed.

## Eleventh capture milestone

Eight native source-pointer/common-handler cases pass. Registered callback815a4c queues the original native buffer pointer unchanged to207730, then event1 to207734, without parsing the buffer or computing GAP state. If the pointer enqueue fails it releases through810e48. If only wakeup fails, the already queued pointer remains owned by the source queue. The actual callback's originating thread is still unknown; the subsequent current app-task pointer dequeue/dispatch chain is verified.

Common815b6a handles source command5 registration response through815ac8: success copies six own-address bytes and invokes stock pairability application816350. Commands0e/0f route vendor handlers. **These source-command values are a different domain from T_IO_MSG AUTH5/CONNECT2.** Stock registration already performs its pairability application; no new custom radio call was added or executed.

Second source handler81f298 reads u16 command atbuffer+2 and contains a larger dispatcher. Current capture ends81f398 before its continuation and PC-relative literal pool around81f464; raw disassembly's inline switch-table bytes are not instructions. Next exact needed current range is81f398/256. This should resolve actual source-command handler targets, then their original handle/instance checks can be traced. No SDK address translation is involved.

Evidence is `native-source-callback-checks.json`, `eleventh-disassembly.txt`, and `hal-map.json`. Original native event data survives the pointer queue, but stale source-instance filtering, native handler chronology and global constructor contexts remain unproven. Live bindings and epoch gate remain closed.

## Twelfth capture milestone

The current81f298 dispatcher and its literal pool are complete. Actual current80e768 inline-table thunk was used, not simulated switch offsets. **513 source-command routes and21 downstream-return/release cases pass.** Downstream bodies were substituted; these tests establish real call addresses/order and release ownership, not their event semantics.

Focused current targets are81d314 for source commands132/134/136/167/182, and81dd18 for8/12/15/17/19/1b/1e/1f/100/124/125/1b8/1b9/1bb. These are source-command values, not public T_IO_MSG subtypes. Candidate authentication/connection roles remain unverified until their actual bodies are read. Next bounded current code is81d314/256 and81dd18/256; no SDK translation is required.

Some compound dispatch paths ignore an earlier handler's return and retain default release1; designated single-handler paths propagate their result. Preserve that behavior. Evidence is `native-source-dispatch-checks.json`, `twelfth-disassembly.txt`, and updated `hal-map.json`. Source-instance freshness and epoch gate remain unresolved; no live binding or image.
