# Profile producer: conditional EB20/E918 proposal

The retained profile updater's call to83eb20 computes the per-step coefficient
bytes20dbe1/e2. Its numericR0 result is discarded at both observed callers.
Preserving the updater's original profile stores/clamp while omitting **only**
BL83f832 makes EB20 and its E918 callee conditionally unreachable after the
already reviewed676 guards and140 emitter/weighted-leaf retirement.

This is a **228-byte whole-range potential proposal for root review**, not a
patch, selected range or production permission. `qualified_reclaim_bytes=0`.
The prior helper-liveness report remains correct for the unmodified updater:
83f832 was a live caller; this proposal adds an explicit new condition to remove
that one call, rather than pretending the old call did not exist.

Phase1 examined exactly three ordinary bodies:83f820, existing local switch
dispatcher83e8fc and immediate caller continuation833dca, plus the two directly
allowed caller fragments. `phase1.json` preserves that checkpoint and its open
publisher boundary. Root then separately authorized **only827448**, inspected
without following its OS call. `reviewed-source.json` saves exact instruction
bytes/hashes for both scopes. No protected, ROM, service/auth/lifecycle or live
body was followed.

The narrow producer proposal is:

| Address | Original | Prospective replacement | Meaning |
| --- | --- | --- | --- |
|83f832|fff775f9, BL83eb20|c046c046|Two non-flag-setting MOVR8,R8 no-ops|

It retains all preceding updater bytes, its8B push/pop frame, return instruction
and literal208598. No replacement is written to an image/file. The original
stores remain exact for all32-bit inputs:

- 20859e receives low8(inputR0), the profile mode.
- 208599 receives inputR1 when unsigned32(inputR1−40)<61, otherwise65.

All other profile fields remain untouched. Those same mode/age bytes feed the
retained independent83f8bc/83ebd0 path; they are not cleared, normalized
differently, or replaced by constants. DC28 and the full48B EWMA prefix remain
intact. No mixed accumulator, drain, cadence, total, initializer or independent
numeric helper is removed.

Data/return closure is instruction-backed, not sample nonexecution:

- 83eb20's complete case table selects only83eb38/83eb80/83eba2 for all256 mode
  bytes. The local dispatcher reads its LR-relative inline table and own stack.
  The helper's only direct global stores are byte writes at20dbe1/e2; its
  retained numeric primitive/read contracts are unchanged.
- 8309ec immediately overwrites returnedR0 with1, then calls retained833dca.
  That constructor fills the same stack message{kind3,operation1,payload1}.
- 830af4 reloadsR1,830af6 overwritesR0 with0, then performs the same original
  following flag store/return. The updater's result does not enter that store.
- Incoming flags are overwritten before the first relevant branch/opaque call.
  Callee-saved registers/SP remain preserved by retaining the original updater
  prologue/epilogue; removed-call scratch results are not claimed identical.

The separately checked publisher827448 closes the concrete stale-register
question. It copies incomingR0 message pointer toR1 immediately; incomingR1 is
dead. Its queue CMP replaces incoming condition flags. On the nonnull path it
definesR2=33, overwrites the temporary pushedR3 stack word with33, definesR3 from
an immutable literal minus21, then definesR2=0 beforeBL12ed6. Thus no incomingR2/
R3 value becomes an explicit OS argument. On the null path it does not call OS;
its preservedR3 is not used as message payload by the retained caller. Incoming
R12 is not read in this body.

This argument does not assume a guessed publisher signature: supplied SDK
`app.map` labels12ed7 as`os_msg_send_intern`, and `os_msg.h` declares exactly five
C arguments(handle,message,wait_ms,function,line), matching the actual registers
and stack word. All explicit source-visible arguments and initialized message
bytes are unchanged. R12 is not a parameter of this public base-standard
interface. The OS body, queue delivery and hardware behavior remain opaque;
neither delivery success nor ROM purity is inferred.

After the prospective call omission, the retained-reference graph becomes:
83f0a4/83f0d2→EB20 originate in conditionally retired emitter code;83f832 is the
new omitted call. EB20 then has no observed retained incoming branch, word or
ADR; both E918 calls originate within EB20. Their literal pools have only own-
helper PC-load consumers. The branch-shaped20dd44 word at83eb1c is separately
pinned as a PC-loaded literal. Arbitrary computed ingress is not globally
disproved; final references must be rechecked after any real integration.

| Conditional component | Whole code/table/pool span, end exclusive | Potential |
| --- | --- | ---: |
|EB20|83eb20..83ebd0|176B|
|E918|83e918..83e94c|52B|
|Total|Both four-byte aligned|228B|

An optional retained2B entry plus preserved2B alignment gap leaves172+48=220
four-aligned interior bytes. Such entry stubs are not emitted or ABI-equivalent
to the original variable return if unexpectedly called; root must choose entry
treatment only after accepting conditional deadness. Neighbor guards protect
83eb1c, independent83ebd0, switch tail83e914 and next entry83e94c. Exact range
hashes/guards are in [proposal-checks.json](proposal-checks.json).

**F594 stays live and contributes0 bytes:** retained independent call8330c6
remains. That function and its DC28 read are not touched. The original676 contract
and conditional140 review remain unchanged, and their conditions remain required.

Run the static proof:

```sh
/usr/bin/python3.13 analysis/r11c-1304-stock/step-removal-review/calculation-retirement-review/profile-producer-review/check_profile_proposal.py
```

The checker pins original/source/SDK/reference evidence, validates the full
mode-table targets, direct store set, caller/publisher instructions and
conditional reference graph. No native execution, sample-nonexecution argument,
9800-suite rerun, original/canonical patch, packing or allocation. All195
canonical pins match. Root review and later focused native/full integration
proof remain required before adoption. `flash_ready=false`.
