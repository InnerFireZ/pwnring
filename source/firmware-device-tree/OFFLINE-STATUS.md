# Reconnected-phone continuation — 2026-11-26

The user reconnected the phone and requested goal continuation. App0.7.9/code36
is now installed; installed bytes match the saved SHA below. Read-only setup
confirmed current R11C_1304/RT11C_V1.0/stock12. Setup buttons/identity/search/Done
and notification policy/access verified; forwarding remained off. Receipt:
`analysis/setup-screen/reconnected-0.7.9/installation.json`.
No custom runtime activation or flash. Preferred64e remains unchanged and
unapproved. The SDK review establishes why source/ownership contracts remain
missing: `runtime-port/uart-source-contract-review/README.md`.
Earlier phone-offline/build-not-installed statements below are historical.

# Current offline checkpoint

Updated 2026-11-25T21:44:02.604395+00:00. Goal is BLOCKED after three consecutive turns with the same unresolved integration/evidence blocker; no custom firmware is approved or flashed.

The preferred current-ring object is `64e090b50153fba75b661223cd2564c185d3a25eb7fe5c37b653edeb8898c02b` at
`runtime-port/build/r11c-runtime-production-prep-m0.o`. It has zero undefined
symbols,27 retained roots and both staging exports;13419 raw flash bytes.
The exact linked ELF is `bf578f45e90fce963f844ae8344f2b306554ade8eb62bfd4b23457d956d744db` at
`image-layout/offline-candidates/menu-heart-64e090b5.elf`.

Reclaimed allowance:1888 bytes; actually used:1884. Append space left:292 bytes.
Private RAM:2824/3024 bytes,200 free. All preferred-build, sanitizer, FINAL,
component and actual packed cold-keyboard checks pass.23 pinned patch records
and15 replacement calls install the qualified button/menu/heart changes. The
actual assembled147244-byte package reparses in the real Android validator,
relinks reproducibly and matches its ELF/original-byte diff. Package bytes were
kept in memory or removed temporary test files; no OTA or release asset published.

Heart-rate page3 is skipped in tap rotation, including saved-page recovery;
manual type1/6 requests use the original refusal response before measurement.
Pulse algorithms/timers are shared, so no pulse-code range was counted as free.
Step counter is unchanged; user authorizes removal only if later complete code
needs more space. Text tab80 stays: phone streams5characters at a time, so25
would save zero ring bytes. Keyboard-script capacity is unchanged.

App0.7.9/code36 is built at `android/dist/pwnring-0.7.9.apk`, SHA256
`d3e402ce4d894ec9337e0fc41b9059fb6a4abbacd9834f80640012cb1f7d5440`.
Notifications/shortcuts use originating app names only, never title/body; old
full-message preference cannot reenable it.99 focused privacy checks and all
build gates pass. Root independently verified version,bytes and matching signer.
Phone is disconnected by user request: this APK is NOT installed. Last installed
version remains0.7.8 as previously observed. No device command was issued.

## Actual release blockers

Native UART command/source adapters and subscription publishing are uninstalled;
required lifecycle/source-epoch, stack-ready and pairability-completion sources
remain unqualified. The real send/request providers exist, but their source
producers/completions are not supplied by resolving linker symbols. Stock12-to-
custom boot/update compatibility is also not established by size admission alone.
Android's approval allowlist stays empty until those gates genuinely close.

Earlier native lifecycle/authentication screening restrictions remain recorded;
do not resume or relabel the blocked workflow, reproduce vulnerabilities or read
secret/auth RAM. All work here was permitted offline firmware/source work. Further
wiring needs the specific missing vendor/controller/loader contract evidence;
repeating unchanged fixture tests does not supply it. Physical behavior remains
untested. `flash_ready=false`; no app asset/hash approval or ring flash.

See `runtime-port/release-status.json`, `runtime-port/PREFERRED-OFFLINE.md` if
present, `image-layout/menu-heart-packing-freeze.json`, `pulse-removal-review/menu-final-review.md`,
`image-layout/release-integration/preferred-artifact-checks.json` and
`preferred-manifest-checks.json` for exact inputs,scope,substitutions and blockers.
