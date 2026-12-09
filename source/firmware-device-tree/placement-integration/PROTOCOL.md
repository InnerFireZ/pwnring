# Placement display contract — implementation work in progress

Scope: current R11C only, extending the existing checked HID application command
channel. This does not install the missing native source adapters or qualify a
physical display/boot transition. Preferred64e and release approval stay unchanged
until integrated code passes its own gates.

## Request

A16-byte checksummed frame uses the existing application family and request-token
allocator. Integers are little-endian.

| Bytes | Meaning |
| --- | --- |
| 0..2 | 72 f3 09: placement operation9 |
| 3..4 | Existing nonzero HID request token; shared stop-and-wait namespace |
| 5 | 1 SHOW/renew;2 RESTORE |
| 6..9 | Nonzero monotonic placement session, persisted by Android |
| 10..11 | SHOW lease duration1..5000ms; RESTORE requires0 |
| 12..14 | Must be zero |
| 15 | Existing additive checksum over bytes0..14 |

Authorization, native source identity and captured connection epoch use existing
runtime checks before operation dispatch. A display operation cannot establish
ownership, encryption or source freshness. Unknown/stale inputs cannot display.
No callback is cast from the native7-argument ABI into a9-argument entry.

## Response and truthful status

Use the existing correlated72 f4 09 response with the request token and existing
result codes:0 operation accepted;1 unsupported;2 invalid/stale;3 busy;4 denied;
5 unavailable/failure. Existing status/offset/flags fields retain their meanings;
bytes12..14 remain zero and all existing reserved-field checks remain strict.

Operation acceptance or a completed display submission is not proof that pixels
are visible. Android must never label it physically confirmed on that basis.
A physical-completion indication requires separately qualified source evidence;
this protocol does not invent one. Public status0 and ATT acceptance are not
placement/display application ACKs.

## Lease and ownership

The application task owns the coordinator. It accepts SHOW only for a currently
verified owner/source epoch, with no upload/HID/neutral/pairing-priority activity,
and a valid current normal display model. Normal frames admitted during a lease
update that model. RESTORE/expiry uses the current model, never a saved LCD RAM
snapshot or an invented blank fallback. An unknown model refuses SHOW.

A newer session supersedes an older one only under the same validated authority.
A closed/expired session cannot be resurrected by delayed SHOW. An old RESTORE
cannot clear a newer lease. Common request-cache retries must not repeat side
effects; a renewal uses a new request token and the same live placement session.
Session/token exhaustion refuses further allocation rather than wrapping.

Owner/source loss, queue fault, physical cancellation and higher-priority stock
or HID actions terminate the lease. Stock transitions also invalidate an app
normal model when it no longer describes the active display owner. No late
expiry/restore may overwrite a subsequent stock action.

Android sends from learned recognition transitions, not animation/upload timers.
Lift, focus loss, detach and disconnect revoke pending SHOW/renewal; queued old
SHOW cannot be transmitted after the session ended. Reconnect is not recognition.
Only an active recognized placement renews a lease. Keep the reliable touch model
and its existing noise/lift behavior unchanged.

Required tests cover malformed frames, auth/busy refusal, token/session ordering,
renewal/expiry and clock wrap, callback ordering, missed lift, stale queued work,
normal-model updates, focus/detach and transport failure. M0 flash/private RAM fit
and native display/stock ownership remain separate integration requirements.
