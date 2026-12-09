# Current continuation — PWNRing 0.6.9 installed

See [root continuation](../../RE-STATE.md) and [readiness](release-status.json).
Installed/open0.6.9/code26; exact APK verified. User told ready to test. Current app
has the complete entrance animation,500ms lift latch, circle margin and a proven
outside-start delivery fix.161 placement +46 controller checks pass. Actual phone
scrolling checks pass; owner placement/lift feedback is pending. Touch stays local.

Firmware agents continue stock wrapper ABI proof and current producer-constructor
mapping. Latest read receipt: `stock-code-probe/ninth-live-read-checks.json`.
No full image or ring firmware write; `flash_ready=false`. Physical display sync,
thread/order/task/wakeup/HAL bindings and independent recovery remain unresolved.

Earlier notes below are historical. A phone restart is still needed to clear the
early stalled native recorder test; owner has been informed.

<!-- LATEST-CONTINUATION-END -->

# Current continuation · PWNRing0.6.1 installed

PWNRing0.6.1/code18 is installed on phone9c8ba04; installed APK SHA256
8799daa65581a5ff257056789c980680b7857321b312a56609787226f43b60cb matches the
signed build. Same package/signing identity; saved preferences unchanged,
auto-connect OFF. [Installation receipt](pwnring-061-installation.json).
HID Scripts is first/default, followed by Text, Button, LEDs, Notifications.
Motion gesture page and background controller are removed; archived TapController
is host-test-only and verified absent from APK DEX.

Firmware setup discovers candidate ring names for10seconds, reads standard DIS
hardware/version after selection, and inspects imported images. Supported families
are RT11C_V1.0 and RT11CR_V1.0. Names do not authorize anything. The reviewed image
allowlist is empty: all currently imported packages remain blocked from installation.
Discovery/identity alone performs no UART/CCCD/MTU/OTA writes. Real OTA remains
untested and disabled. The transport has no block-ID in its ACK; delayed duplicate
ACK ambiguity is an additional release gate. [Protocol/design](android-ota-design.md).

Owner chose RAM-only scripts and then delegated the choice to avoiding bricking;
keep RAM, no routine flash writes. Maximum512 program instructions, including
characters/keys/delays (1576-byte profile).500 plain US ASCII characters fit with
limited extra commands. No execution on upload/reconnect. Actual runtime previously
ignored the second physical press after completion: reproduced in
repeated-payload-before.log and fixed to re-arm HID_DONE only on a new physical
press. Profile survives completion/exit/disconnect; restart clears it. Starting a
replacement upload invalidates the previous RAM script; failed upload must be retried.

All20 offline component/ARM checks pass, plus17 actual service-method checks and18
actual Activity-method checks. Seven Java suites include the archived controller
fixture; the APK does not include it. These do not prove actual custom keyboard/OTA.

The one-shot temporary com.bako.pwnringstockprobe ran after owner unlocked phone
and allowed Nearby devices through the normal prompt. It independently read exact
RT11C_V1.0 / RT11C_1.00.12_250610, matched the stock flash anchor against the preserved
manufacturer package, and read ROM0x4900/0x12c30 (256bytes each, twice matching).
Original UART CCCD0100 was restored and acknowledged. No pairing/name/OTA commands,
RAM/bond-data reads or firmware changes. Helper uninstalled; phone returned to
PWNRing. [Live read receipt](stock-code-probe/live-read-checks.json).

New ROM code partially matches historical R12 captures (192bytes at4940 and256bytes
at12c30). Unread historical literal values remain REFERENCE ONLY, not third-ring
bindings. Dispatcher4926 is indirect through an unread slot; its actual active
target/completion behavior is still unresolved.

Stock startup calls vendor update_ram_layout@4a78 from82669e with actual arguments
28672app-global /29696data-heap /0cache. Reserved app globals207c00..20ec00, while
known copied/zeroed/BootOnce state ends20e030. Candidate tail3024bytes; compiled
Cortex-M0+ runtime state is2056bytes. Candidate pointer20e030/state20e040..20e848
leaves952bytes, but stock startup does NOT clear this tail and dynamic ownership/
corrected-policy size are unverified. No runtime address was changed to use it.
[RAM-budget evidence](stock-ram-budget.json).

Stock button dispatcher838a58 executed offline with real switch thunk83e8fc:
event12 ->838a3a; event13 ->83b1a2 (page getter). Conditional callee82a118 is a
return-zero stub. This establishes no independent recovery path.
[Bounded fixture](stock-button-dispatch-check.json); native evidence exported to
native-hold-recovery-evidence.json and owned Ghidra context closed.

**No full custom image, no ring flashing, flash_ready=false.** Pairing/completion,
private-state initialization/ownership, full R11C device ports/layout, independent
recovery and hardware regressions remain mandatory. Owner has no recovery tools.

---

# R11C_1304: official stock base captured · 25 November 2026

Owner scope: existing Android app, now requested as PWNRing, physically triggered keyboard/DuckyScript,
blinking outer LEDs, display messages and status. Pulse measurement is excluded.
Keep this third ring usable; preserve normal display, button and charging.

## Device and artifact

- Ring: R11C_1304, Bluetooth `XX:XX:XX:XX:XX:XX`.
- QRing's actual update request: `RT11C_V1.0`, installed `RT11C_1.00.12_250610`.
- Offered update: `RT11C_1.00.17_251215`, hardware `RT11C_V1.0`.
- Original: [RT11C_1.00.17_251215.bin](../../firmware/original/R11C_1304/RT11C_1.00.17_251215.bin), read-only, 135708 bytes.
- SHA-256: `2d0f480efde36a17bdd1896020fff2a4f2b3105da72077b1d0b9664a29aaf1c2`.
- Manufacturer URL returned by QRing: `http://api2.qcwxkjvip.com/download/ota/RT11C_V1.0/RT11C_1.00.17_251215.bin`.
- HTTPS at the identical host/path, with ordinary certificate verification, returned identical bytes.

This is the offered upgrade package, not a device dump, a full
flash/bootloader dump, a tested rollback route or a custom firmware image. Nothing
was installed on the ring. Do not modify this original or transplant the old R12
patch offsets, RAM slots, image header or peripheral assumptions into it.

## Capture and cleanup evidence

[Official download receipt](official-update-capture.json) contains the sanitized
request/response, source URLs, HTTP headers, hashes, length/checksum checks and HTTPS
cross-check. It contains no QRing authorization token. [Request](restart-metadata-0.json)
and [response](restart-metadata-1.json) came from QRing's normal startup check after
temporarily enabling its own diagnostic logging. The original shared DFU cache held
only an older R12 file and was not used as the new base.

[Capture session](capture-session.json) confirms Log switch restored OFF and the
separate Developer/test-server switch unchanged OFF. No root, proxy, custom CA,
app replacement, unbinding, reset or firmware transfer was used. The availability
confirmation dialog was cancelled; its Confirm control was never pressed.

Important app behavior: `DeviceFirmwareUpdateViewModel.f` starts a download from
the returned URL; `DeviceFirmwareUpdateActivity$setupViews$3` calls `Activity.k`
when download completion is successful. Opening the actual installation activity
is unsuitable for download-only capture. QRing's normal app restart was used to
obtain metadata, and the laptop downloaded the file separately.

[Final device page](post-capture-device-ui.json) shows QRing Connected to R11C_1304,
firmware1.00.12, battery90%. Temporary UI XML and screenshot were removed. Owner now confirms normal physical display, button response and charging; see
[owner baseline](owner-baseline.json). No hardware recovery tools are available.

## Verification and remaining gates

The unmodified file passes QRing wrapper magic, both wrapper length fields, wrapper
byte-sum checksum, exact response/header hardware/version agreement, inner length
and word alignment. Its vendor application CRC field is zero; calculated CRC16 is
44693. Do not describe this as a vendor-supplied matching application CRC/signature.

Fresh Java Protocol/TapController/NotificationWindow/HidScript/HidTransfer suites,
offline flasher self-test and transport regression passed. `flash-keyboard` now
rejects the retired1.02.01 before loading an image or opening radio. The same
regression verifies the existing1.03.07 block. These are host checks, not evidence
of working keyboard pairing, typing or recovery on this ring.

Current analysis chunk: stock initialization and callback ownership reviewed;
Ghidra evidence exported and owned contexts closed. See
[native flash evidence](native-first-pass-evidence.json),
[native initialized-RAM evidence](native-ram-evidence.json), and
[installed1.00.12 evidence](native-installed-1.00.12-evidence.json).

The exact installed-version manufacturer file was also obtained, without reading
flash from the ring: [RT11C_1.00.12_250610.bin](../../firmware/original/R11C_1304/RT11C_1.00.12_250610.bin),
135816bytes, SHA256cb9cc77ff9db034d36f302bb6b85617d36970455e6e7a7b3200917d4520e968a.
Its URL was inferred by substituting the installed filename in the official same-model
HTTPS directory, not returned by QRing. [Receipt](installed-version-download-check.json).
Both files remain read-only OTA application packages, not full device backups.

## Prepared changes and tests

Shared HID registration previously cleared an occupied stock callback slot and
proceeded to allocation. It now rejects occupied slots without altering them or
calling allocation/security/service setup. Actual compiled ARM regression reproduces
the failure before the fix and verifies slot/neighbors after it. Legacy runtime RAM
address0x209e84 is not an R11C state binding; no full firmware port/image was made.

Android source0.6.0/code17 targets R11C_1304 and requires exact hardware plus reserved
RT11C_1.04.01_251215 before notifications/custom commands. No complete firmware image
exists for that version. Phone remains ORBIT0.5.4/code16, untouched. PWNRing black/
electric-red UI and icon redesign is complete; signed APK0.6.0 is built, not installed.

[All18 offline checks](all-offline-checks.json) pass: five Java suites,11 C component
suites with address+undefined sanitizers, vendor ARM initialization and compiled
registration/Thumb1 instruction audit. The old port suites use mocks. The compiled
registration test uses the legacy slot with occupied values, including an R11C
callback value fixture; it does not prove R11C runtime integration.

Reproduce from workspace root:

```sh
/usr/bin/python3.13 analysis/r11c-1304-stock/check_components.py
python3 android/build.py
python3 flash_ring.py self-test
python3 analysis/hid-project/test_keyboard_preflight.py
```

## Stock1.00.17 memory ownership

`prepare.py` runs actual stock Thumb initialization in Unicorn with explicit
memcpy/zero/memcmp substitutions. Service registration is modeled successful while
the actual UART wrapper executes. This is not full boot/silicon/radio emulation.

- Flash0x8465b0 to RAM0x207c00,0x8b0bytes; flash0x846e60 to RAM0x2084b0,0x2a4bytes.
- BSS0x208754..0x20df68 is zeroed.
- BootOnce0x20df68..0x20e030 is stock interrupt/vector overlay data, not spare state.
- Secondary0x216000 initialization is empty; enabled/free RAM there is unproven.
- UART wrapper0x82dc78 writes callback0x82d065 to stock-owned0x209c10 after
  registration0x83c008. Preserve this slot even if read xrefs are absent.

[Stock initialization](stock-initialization.json) checks exact copies/BSS, overlay
loading/idempotence, invalid overlay, redzones, corrupted-base rejection and UART
slot ownership. Separate ELF inputs are flash-only, boot-only RAM (SHA59e4342649329979f86e6b239044d6f88f70f4b430643e9d47928cabd2a41ed7)
and callback-registered RAM (SHAa6b38199b95d6800f94335cf580e21a3b81970cb47dcf56fe62aef433211acea).
Never overwrite an input while its provider context is open. Native provider was
REA6.10.1/Ghidra12.2 with generic ARM language: validate Thumb/switch boundaries
using actual instructions. Failed decoding proves no absence. Masked matches in
port-candidates.json are unverified leads only.

Installed1.00.12 UART write0x82d826 forwards through82b9e2 to dispatcher82b62e.
C0 branch82b97c calls82a910 (length clamp512), then82a79c copies source bytes into
14-byte notification payloads. Generic receive also touches activity/sensor state
through82de6a. No new live diagnostic/helper was created, installed or run.

## Remaining flash gates

The owner has no hardware recovery tools. A saved official BIN is insufficient if
Bluetooth/OTA becomes inaccessible. Keep release-status.json flash_ready=false:

1. Prove private runtime RAM ownership and heap headroom; preserve stock callbacks.
2. Integrate actual pairing/authentication and completed-operation events.
3. Preserve reachable OTA and establish independent recovery if custom pairing fails.
4. Complete R11C device ports/name restoration, full runtime link and code/OTA bounds.
5. Complete compiled boot/charging/button/display regressions, then controlled device checks.

No full custom image was generated or flashed. Passing portable/model tests does
not establish hardware operation. The partial R12 next-ring1.02.03 kit remains
reference code, not an R11C replacement. Retired201/307 must remain blocked.

Final app: [PWNRing0.6.0 APK](../../android/dist/pwnring-0.6.0-r11c-preparation.apk),
[build receipt](../../android/dist/pwnring-0.6.0-r11c-build-report.json),
[icon preview](pwnring-icon.png), [UI checks](pwnring-ui-checks.json). Same package
and signer as the old custom app; in-place update preserves app data. Not installed.
