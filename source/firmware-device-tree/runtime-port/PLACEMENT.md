# Placement display requirement: pending contract

The user requires recognized placement on the phone to display1337 on both PHONE
and PHYSICAL RING, with lift restoring normal phone preview and ring display.
An animation timer/upload completion is not recognition or physical confirmation.
Current `device.c` renders1337 for HID RUN only; `runtime_display` is void and
unbound, so it proves neither controller acceptance nor visible output. The
legacy owner-gated text path accepts up to five glyphs outside HID mode but has no
transaction ID/application display ACK/restoration lease. Existing HID commands
0..6/8 do not provide a placement operation; public status0 is not a display ACK.
No new opcode or stock command is assigned in this component.

Minimal future path, after root-reviewed protocol and actual display binding:

1. App recognition source must produce a verified placement transition and a new
   session token; transport reconnect alone is not placement. Send a bounded
   owner/connection-epoch/token-bound SHOW request through serialized app IO.
2. Consumer rechecks exact encrypted owner identity/current epoch, validates the
   placement generation, and rejects BUSY during upload/HID ownership. HID RUN
   and physical hold/cancel must take priority; no silent overwrite of running
   status or deferred SHOW after the placement ended.
3. One display coordinator owns normal preview state and the placement lease.
   It renders1337 using the verified display completion contract; only then sends
   a correlated result to the phone. Phone distinguishes pending and confirmed;
   radio latency prevents a literal simultaneous physical update guarantee.
4. LIFT sends an idempotent matching RESTORE. Stale SHOW/RESTORE cannot affect a
   newer placement session. Expiry, owner/epoch loss, queue fault, cancel and
   disconnect release the lease to the current normal display model, not an old
   raw LCD RAM snapshot. Restoration completion/failure needs explicit status.

Required proofs: real recognition source and noisy/lift transitions; actual LCD
apply/completion and stock display ownership; correlated response across BLE
write/app-ACK ordering; busy policy and missed-lift timeout; restore under stale
queues/reconnect/error. No app/production schema, arbitrary RAM, stock display
command or live ring state changed here. Hardware bindings and recovery remain
unverified; zero approved custom firmware images exist.
