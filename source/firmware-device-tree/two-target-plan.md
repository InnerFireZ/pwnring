# Two firmware targets in PWNRing

The Android app selects one of two immutable catalog entries using the ring's
reported DIS hardware string. Bluetooth names and user-entered filenames do not
select a target. Unknown hardware has no catalog match. Files for the two models
must never be interchanged or converted by editing a hardware ID.

| Reported hardware | Development base | Bundled package | Current scope |
| --- | --- | --- | --- |
| `RT11C_V1.0` | `RT11C_1.00.17_251215` | `firmware/reference/REFERENCE_ONLY_RT11C_1.00.17_251215.bin` | New ring; eventual device validation after remaining gates |
| `RT11CR_V1.0` | `RT11CR_1.00.09_260424` | `firmware/reference/REFERENCE_ONLY_RT11CR_1.00.09_260424.bin` | Offline tests only; Android installation always disabled |

The reference baseline describes the firmware being ported, not a claim that the
selected ring already runs it. The third ring last reported stock1.00.12 and is
still identified as the new target. Matching a hardware entry does not approve a
source-to-target upgrade or supply a custom PWNRing candidate.

## What is bundled

Both files are **exact original manufacturer application OTA packages**, preserved
under names and a directory explicitly marked `REFERENCE_ONLY`. They are not
PWNRing firmware candidates, full flash/bootloader backups or recovery guarantees.
The original workspace files were read and hash-checked, never modified.

- New base:135708bytes, SHA-256
  `2d0f480efde36a17bdd1896020fff2a4f2b3105da72077b1d0b9664a29aaf1c2`.
  Source: `firmware/original/R11C_1304/RT11C_1.00.17_251215.bin`.
- Old base:142744bytes, SHA-256
  `3f27c47d5ab829ad768e4f4dcfb2aa5153f36dcbb1e3defd721520920ce5a3fb`.
  Source: `firmware/original/RT11CR_1.00.09_260424.bin`.

`FirmwareCatalog.Entry.loadReference` bounds reads to the pinned size, parses the
actual package and requires exact hardware, baseline and SHA-256 agreement. A
truncated, oversized, corrupt, unknown or mixed-model/base asset is rejected.
The returned reference object stays separate from an installable candidate.

## Installation remains unavailable

Neither hardware target has a complete reviewed custom image. Both catalog
entries report `candidateAvailable=false`, and the private `FirmwareImage`
reviewed-release allowlist remains empty. Merely bundling a stock base cannot
enable installation or add keyboard/display features to stock firmware.

The old model has an additional unconditional gate in both
`FirmwareImage.blockReason` and `releaseFor`: `RT11CR_V1.0` is offline-test-only,
including if a future reviewed-release entry is added. This is enforced below
the UI, with no user setting or imported metadata override. No old-target device
is available for validation in this work; host tests are not hardware evidence.

For the new target, private RAM/heap, actual pairing/authentication completion,
R11C device ports and boot/charging/button/display regressions, layout/OTA bounds,
the no-index data-ACK limitation and independent recovery remain open gates.
No firmware transfer was performed as part of this catalog work.

## Integration and verification

`FirmwareCatalog.forHardware(hardware)` returns an exact entry or null;
`entries()` returns an immutable two-entry list. Entry metadata is final.
The Android UI should load the matching reference through
`entry.loadReference(name -> getAssets().open(name))` after reading DIS identity,
display the reference and candidate status separately, and keep installation
disabled when no separately reviewed candidate exists. Package the assets with
`aapt2 link -A android/assets` in the existing build.

`FirmwareCatalogTest`, `FirmwareImageTest` and `FirmwareTransferTest` passed in a
fresh Java8-compatible host build with compiler warnings treated as errors.
Evidence and exact source/asset hashes: [two-target-checks.json](two-target-checks.json).
The tests include both actual bundled stock files, immutable/exact hardware
selection, corrupt/mixed-base rejection, old-target installation blocking and the
existing fake-transport protocol regressions. No radio, phone or firmware writes
were used; neither target is flash-ready.
