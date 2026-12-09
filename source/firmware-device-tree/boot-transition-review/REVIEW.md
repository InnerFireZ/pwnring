# Stock12 to stock17-based custom transition: source audit

The supplied SDK explains both original image headers, including their ROM UUID
and SDK build record. It does **not** qualify the installed stock12 updater and
bootloader accepting and booting the custom stock17-derived application.
`flash_ready=false`; no release gate or canonical packing source changed.

## New discriminating evidence

`check_vendor_metadata.py` compiles `vendor_layout_check.c` against the actual
supplied SDK headers for Cortex-M0+/Thumb using Clang21, with no linking or device
execution. The checks establish the vendor's control-prefix size, application
image ID and header field offsets. The script then checks the SHA-pinned stock12
and stock17 originals, and rejects five deliberately changed metadata/length cases.
Run from any directory:

```
/usr/bin/python3 /home/bako/ring/analysis/r11c-1304-stock/boot-transition-review/check_vendor_metadata.py
```

Both originals have:

| Field | Evidence |
|---|---|
| Image type | `AppPatch=0x2793`, IC 12, control `0x0981` |
| Envelope | 80-byte package wrapper + 1024-byte vendor header + declared payload |
| Destination | image base `0x826000`, execution/load base `0x826400`, load length 0 |
| Declared ROM UUID | `f94c6b7e11c5eb118282f74a0c0cef5b`, exactly `rom_uuid.h:3` |
| SDK build metadata | word `0x1041` decodes to 1.4.1/build 0, commit `0x1201a39e`, customer `sdk#####` |

The build metadata exactly matches the supplied SDK's `version.h`.
`system_rtl876x.c:300` assigns `DEFINE_rom_uuid` and lines 335–344 populate the
SDK version/commit/customer fields. This resolves the meaning of the preserved
package word at `0xb0`; its value is an SDK build record, separate from the human
RT11C application release strings. The matching UUID is the image's **declared**
ROM target, not an independent observation of the running ROM.

Stock12's payload is 134712 bytes; stock17's is 134604 bytes. Both pass the exact
envelope accounting. `vendor-metadata-checks.json` pins the originals and reviewed
vendor inputs. No packing suite was rerun and no firmware artifact was generated.

## Vendor contract and its boundary

The supplied `RTL8762E OTA User Guide EN.pdf` pp 15–16 documents a conditional
non-bank-switch flow: completed and integrity-checked temporary images become
ready; startup copies a ready, non-obsolete image from OTA_TMP to its designated
image area and marks the temporary copy obsolete. Pages 19–21 distinguish a bank
switch flow requiring the appropriate OTA Header version and bank images from
the non-switching temporary-copy flow. These are vendor mechanisms conditional on
the actual project's configuration, not a current-ring compatibility statement.

The provided source keeps those critical configuration decisions behind APIs:

- `dfu_flash.c:254` bounds an image using
  `get_temp_ota_bank_size_by_img_id`; this is a size check.
- `dfu_flash.c:890` selects a temporary image address, branches on
  `is_ota_support_bank_switch`, and delegates integrity validation to
  `check_image_chksum`.
- `patch_header_check.h:267–318` declares those bank/map/check APIs. No definitions
  of the five relevant bank/check functions were found in the supplied SDK C
  sources searched for this audit.

The SDK's silent-OTA example flash map is not the ring map:
`board/evb/silent_ota/flash_map.h:72` sets OTA_TMP `0x85b000` and line 88 sets
APP `0x832000`. Both original ring headers instead declare APP `0x826000`.
The bounded supplied-source/configuration search found no RT11C-specific map or
compatibility assertion for the installed 1.00.12 to 1.00.17 application transition.
The generic silent-OTA application is not evidence that the ring's custom update
service invokes the same complete path.

## Exact remaining transition requirement

The existing `image-layout/source-admission-checks.json` proves valid-size
admission for both originals; it is unchanged. Matching header layout, SDK build
record, target UUID and admission code make the package internally consistent,
but leave these target-specific facts unproved:

1. The installed stock12 custom updater's complete validation/commit/reset path
   accepts the **whole** stock17-derived AppPatch header and payload, not merely
   its length, and supplies the ready/obsolete state its boot path requires.
2. The current unit's actual active/temporary map and bank/copy configuration
   place that image at `0x826000` without requiring a companion OTA Header,
   ROM-patch, upper-stack image or other coordinated update.
3. The boot environment retained by that application-only update supports the
   new application's startup and persistent configuration. Existing modeled
   packed cold-boot checks do not execute the installed bootloader transition.

A current-R11C board/update-source implementation or vendor document explicitly
covering those facts could resolve the gap. The supplied generic SDK and two
application packages do not provide that contract. No native loader tracing,
device reads, update attempt, recovery assumption or approval artifact was used.
The existing release refusal in `release-integration/verify_release.py:108`
therefore remains correct. Operational source/subscription/completion installation
gates are separate and unchanged.

## Existing official update offer reviewed during goal continuation

The saved `official-update-capture.json` outside the SDK records the normal vendor
startup check for hardware RT11C_V1.0/source RT11C_1.00.12_250610. Its response
offers RT11C_1.00.17_251215 for the same hardware. The downloaded reference matches
the pinned stock17 hash, with an independently saved HTTPS byte/certificate
cross-check. `official-offer-checks.json` revalidates those exact recorded fields
and file bytes without a new network or device action; private request fields
are not copied.

This is positive vendor-offer evidence supporting selection of the stock17 base;
it must not be described as merely two arbitrary version strings. The earlier
bounded SDK-source search did not include this receipt. It does not establish
acceptance/boot of a modified custom image, its code integration or recovery, so
the custom transition and release gates remain open. No test success or firmware
approval is inferred from the offer.

## Application finalization checked separately

`check_app_finalize.py` locates the same unique, SHA-pinned 60-byte routine in
both original applications: stock12 `82e332`, stock17 `82e722`. The entry's actual
Thumb literal load supplies each version's context; no offset delta is assumed.
Six isolated execution cases pass using the normal stock17 transfer length:
completed data transfer, an incomplete transfer, and information received before
the data phase, on both originals. Stack/callee-saved register and context-neighbor
checks pass; only the successful completion advances phase3 to phase4. The ACK
callback is a declared fixture capturing command4/result, with an arbitrary return.

The routine checks phase3, then compares bytes written with package length minus
the 80-byte wrapper. Its only call is that ACK callback. This **particular
routine** contains no whole-image CRC, checksum or flash-validation call. That
observation does not establish the absence of validation elsewhere, nor does it
qualify an update by itself. The earlier size-admission receipt remains unchanged.
The payload-fragment CRC dispatch and first-block wrapper handling were inspected
statically only; the complete parser, writer and activation path were not executed.

Run with the installed interpreter containing Unicorn:

```
/usr/bin/python3.13 analysis/r11c-1304-stock/boot-transition-review/check_app_finalize.py
```

`app-finalize-checks.json` pins this checker and both originals. No flash write,
ROM/reset function, device operation or custom firmware image was executed or
generated. Whole-image integrity/commit and actual loader compatibility remain
release requirements; `flash_ready=false`.

## Persistent-save difference in the original activation paths

`activation-save-observations.json` pins and checks the direct application calls
and their small save helpers, without executing them:

| Original | Activation call | Helper | RAM buffer | Requested offset / size |
| --- | --- | --- | --- | --- |
| stock12 | `82e3ac` | `8296c6` | `208988` | `200` hex / 164 bytes |
| stock17 | `82e79c` | `82970e` | `2089a4` | `200` hex / 100 bytes |

Both helpers store magic `a1b2c3e5` at the buffer start and call low address
`7b32`. The supplied SDK map names its Thumb address `7b33` as `ftl_save`, whose
header declares `(pdata, offset, size)`. This supports a static interpretation
as a persistent application-record save; the SDK symbol alone does not prove
the running unit's ROM implementation. Neither helper's return value establishes
successful persistence.

The different sizes are a concrete compatibility question, not evidence of a
broken migration. A separate bounded load/default review must establish whether
the retained prefix and fields are compatible or explicitly reinitialized. No
record fields have been named from guesswork and no settings were changed. This
observation cannot substitute for whole-image commit or loader proof.
