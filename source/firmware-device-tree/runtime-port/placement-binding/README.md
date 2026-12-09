# Placement lease coordinator — isolated candidate

The pure application module is implemented and tested. It is not connected to
operation9, a native display writer, target storage, or the canonical build.
Preferred64e, prepare.py and all existing release gates remain unchanged.

Reproduce with `/usr/bin/python3.13 analysis/r11c-1304-stock/runtime-port/placement-binding/check_placement.py`.
All207 host assertions pass under ASan/UBSan. The same207 assertions also pass
with the actual compiled M0 module and C harness in Unicorn; only standard C
memset/memcmp/copy/printf/assert boundaries are substituted. No device code,
controller, native authentication or lifecycle code is executed.

The retained pure module costs634 flash bytes,307 audited Thumb-1 instructions,
zero writable ELF bytes and zero undefined symbols. Its state is36 caller-owned
bytes; prepared work is28 stack bytes, with the frame aligned at offset8. No
runtime struct/queue/RAM address is shifted or allocated. A future guarded target
binding may consume36 of the existing200 spare private bytes only after review.

The separately linked candidate is
`build/placement-candidate-m0.o`, SHA256
`bb6a7589389874eca684e035f79edd439e59fa09d9b218235d66b5083410b256`.
It retains the27 preferred roots, both staging exports, and four new roots below.
Its14053 raw flash bytes include634 new bytes before actual placement/glue.
Source/flags/commands and exact object receipts are in checks.json/commands.json.
Passing module tests does not establish fit or installation.

## API and required caller ordering

The serialized application task owns a zero-initialized `struct pwn_placement`.
The existing caller remains the authority for encrypted owner/source identity,
captured epoch, common header/opcode/request token/checksum and request-cache
idempotence. This module cannot establish those properties or authorize a caller.

1. `pwn_placement_normal(s, epoch, frame)` admits the current normal16-byte frame
   from a qualified normal model. It copies the frame, not an LCD RAM snapshot.
   NULL cancels and invalidates that model before a stock UI fallback. Stale or
   zero epochs reject. A newer epoch clears all previous-source model/lease state
   before a new frame can be admitted. Epoch wrap is refused, matching the queue's
   exhaustion contract; no epoch is invented here.
2. `pwn_placement_command(s, epoch, now_ms, request16, flags)` validates the
   operation9 payload described in placement-integration/PROTOCOL.md. The common
   authenticated frame/token/checksum checks stay at the caller. SHOW lease is
   1..5000ms, session is nonzero, RESTORE lease is0, reserved12..14 are strictzero.
   Results use the approved existing codes:0 accepted only,2 invalid/stale,
   3 busy/unknown normal model.
3. `pwn_placement_prepare(s, epoch, now_ms, flags, work)` runs on application
   ticks and before priority/cancellation transitions, even without new commands.
   It emits SHOW1, RESTORE2 or no work0. SHOW derives1337 from the admitted model
   while preserving its other display fields; RESTORE copies the latest normal
   model at preparation time. It does not retain a placement-start frame.
4. The caller performs the actual synchronous submission and immediately calls
   `pwn_placement_submitted(s, work, did_submit)` in the same serialized operation.
   Result0 means submitted only;5 leaves the phase pending;2 rejects stale work.
   A normal RESTORE whose frame no longer matches the current model is rejected.
   Work must not be queued or held across normal-model changes: bookkeeping after
   a bad asynchronous use cannot prevent a physical write that already happened.

No APPLIED enum, completion API, success ACK generator or native display port is
provided. An accepted operation, submitted work or returned void native function
cannot prove physical pixels. The parent protocol explicitly leaves Android's
physical status pending until separately qualified evidence exists.

## Ordering and priority rules

The state tracks both the active session and a distinct session high-water mark.
Session IDs strictly increase within a validated source epoch; max-value
exhaustion cannot wrap. Same-session live SHOW renews its deadline without another
display submission. A canceled or expired accepted session cannot reopen.

RESTORE before the first SHOW tombstones that ID, blocking a delayed SHOW. A
RESTORE for another active session never clears that session. A future RESTORE
may advance the high-water mark; the older active session can then expire or be
restored but cannot renew below that mark. A newer permitted SHOW supersedes it.
Matching repeated RESTORE does not repeat submitted normal work. Nonmatching
older RESTORE returns stale result2 and cannot change the newer lease.

BUSY terminates SHOW and suppresses placement work until the higher-priority
operation releases. Pending normal restoration then uses the current model.
CANCEL handles the caller's owner loss, queue fault or physical cancellation.
INVALIDATE_NORMAL, or normal admission with NULL, cancels without a later stale
restoration over a stock UI owner. No timer origin or LCD state is guessed.
Clock subtraction is wrap-safe for the bounded lease and normal timely polling;
lease expiry requires the real caller to continue polling.

## Explicit integration gates

The supplied native display path has no physical completion proof and may block.
The current firmware also has native page/charging/refresh writers that bypass
the application model. No qualified invalidation publisher for all those writers
was installed by this module. A frame once sent by the app must not therefore be
declared globally current merely because it was cached here.

Real source/owner validation, operation9 dispatch, guarded state storage, busy and
cancel call sites, normal-frame ownership/invalidation, bounded display submit,
actual fit and hardware behavior remain separate integration work. No unresolved
contract is replaced by a synthetic success. `flash_ready=false`.
