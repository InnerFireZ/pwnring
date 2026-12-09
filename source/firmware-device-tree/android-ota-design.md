# Android firmware setup components

`FirmwareImage` parses and identifies the two observed hardware families:
`RT11C_V1.0` and `RT11CR_V1.0`. Recognizing hardware or a valid stock BIN does not
approve conversion. The private reviewed-release allowlist is **empty**. No
currently imported package can start an OTA transfer, including the reserved
`RT11C_1.04.01_251215` name and every historical candidate.

Each future release entry must pin the complete package SHA-256, hardware,
installed source version, target version, reviewed fragment size and data-write
type. Add an entry only after full layout/RAM, pairing/controller, boot/charging,
and independent recovery gates are closed. There is no external approval flag,
version-only approval, metadata import bypass, hardware-ID rewrite or override.
Retired1.02.01/1.03.07 source/target versions are rejected even if an entry exists.

The subsequent two-target request additionally restricts `RT11CR_V1.0` to offline
tests. Both image-level approval methods unconditionally block its Android
installation, independently of future release metadata. The bundled stock
reference catalog and its integrity checks are described in
[two-target-plan.md](two-target-plan.md); reference files are never candidates.

## Public contract

- `FirmwareImage.parse(byte[])` validates size0x2800..0x24050, four-byte alignment,
  magic, both outer lengths, byte-sum, padded ASCII identities, model/version
  agreement, application control/length/address bounds and any nonzero inner
  CRC. The original bytes and returned copies cannot mutate the image object.
  Vendor originals have a zero inner CRC; this is reported, not called a matching
  signature. Approval additionally requires the pinned SHA-256.
- Fields: `hardware`, `version`, `sha256`, `applicationCrcPresent`.
  Methods: `length()`, `bytes()`, `recognizedHardware(hw)`,
  `blockReason(deviceHardware,sourceVersion)`, `isApprovedFor(...)`.
- `FirmwareTransfer.Port` serializes all methods/callbacks on one thread and
  supplies `send(fragment,withResponse,locallyAccepted)`, `schedule`, `cancel`,
  `currentPreflight`, monotonic `nowMs`, and `changed`. Local write acceptance
  means the current fragment reached the Android transport; it is not a device
  application acknowledgment. Never call it on a failed write callback.
- `Preflight(address,hardware,firmware,battery,batteryReadAtMs,sessionId,attPayload,
  servicesVerified,otaSubscribed,normalTrafficStopped)` is immutable. Populate it
  only from the selected current GATT's actual identity/battery/service/CCCD
  results, never from a Bluetooth name. Stop other UART/HID traffic first.
- `start(image,confirmed)` requires an approved matching image, explicit review,
  current session/address, verified services and subscription, exclusive
  transport, a50..100% battery sample at most30seconds old and ATT payload20..244.
  A rejection sends **zero OTA commands**. Image import/inspection alone must not
  call start or send battery/UART/CCCD writes.
- Feed only that GATT's OTA characteristic notifications to
  `onAck(bytes,sessionId)`. Feed disconnect/write failures to
  `onDisconnected(sessionId)` / `onTransportError(sessionId)`.
- Getters: `state()`, `status()`, `acknowledgedBytes()`, `totalBytes()`,
  `flashStarted()`, `transferFinalized()`. A finalized transfer is not a verified
  boot. `WAITING_DISCONNECT` follows command5 local acceptance; a disconnect after
  command5 submission may arrive first and is handled without resending.
- On `WAITING_READBACK`, connect again, read DIS hardware/version and call
  `onReadback(newPreflight)` with a **new** GATT session ID. Only the same selected
  address, exact image hardware/version and verified service identity produce
  `VERIFIED`. Old callbacks, rejected writes, missing replies, failed readback
  and timeouts never produce success. Post-reboot readback deadline is120seconds.
- `stopBeforeStart()` cancels only before any OTA command. Mid-transfer stop is
  not advertised as safe cancellation or rollback. A failure has unknown device
  outcome and cannot restart this controller. No automatic retry/resume/reflash.

## Actual protocol evidence and limitations

The implementation follows `flash_ring.py:67` (CRC/frame),`:82` (ACK parser),
`:189` (fragment transport),`:403` (characteristic UUIDs), and`:458` (sequence):

1. Frame is `bc command u16le_payload_length u16le_crc payload`, CRC16 reflected
   polynomial0xa001, initial0xffff. Golden start `bc010000ffff`.
2. ACK is exactly7bytes with payload length1, matching payload CRC and command,
   status0. Golden block ACK `bc030100bf4000`.
3. Start1; info2 contains type1/u32length/u16CRC(entire BIN)/u16byte-sum;
   data3 contains one-based u16block index and up to1024 BIN bytes; finalize4;
   activation/reboot5. The entire outer package is transferred, not only its app.
4. R12 paths used acknowledged writes; later R11C data used write commands with
   negotiated MTU. Neither is assumed universally: future reviewed release
   metadata must select the verified mode and fragment bound.
5. ACKs contain **no block index or request nonce**. A delayed duplicate command3
   ACK arriving after another complete command3 block cannot be distinguished
   from the current ACK by this protocol. The controller rejects observable
   early/duplicate/wrong/corrupt replies and serializes writes, but cannot prove
   all delayed-duplicate cases safe. This is an explicit remaining release gate,
   not evidence that Bluetooth replay/order integrity has been established.

No full image is approved, no actual transfer ran and no recovery route was
validated. The code does not make the existing ring flash-ready.

## Verification

`FirmwareImageTest` checks valid synthetic wrappers, malformed identities/bounds,
checksums and CRCs, immutable data, retired releases, no approved image, and the
three preserved manufacturer packages when their directory is supplied.
`FirmwareTransferTest` uses a fake GATT port and a reflection-only synthetic
release to reach private engine states; no test approval hook ships in the app.
It checks full1024-byte and partial final blocks,20/244-byte fragmentation, both
write modes, both callback/ACK orders, fresh battery/no-write preflight rejection,
stale callbacks, corruption/status/order errors, timeouts, transport loss,
pre-start-only cancellation, reboot callback races and new-session readback.
These are component tests, not hardware/controller or recovery validation.
