# Current R11C release integration gaps

Updated 2026-11-26 after the user reconnected the phone. This is an implementation
and receipt review; it does not resume the earlier restricted native
lifecycle/authentication workflow. Current ring remains stock12.

## Implemented and qualified offline

The preferred production object is `64e090b50153fba75b661223cd2564c185d3a25eb7fe5c37b653edeb8898c02b`:
zero undefined ports,27 retained roots,13419 raw flash bytes. The exact packed ELF
is `bf578f45e90fce963f844ae8344f2b306554ade8eb62bfd4b23457d956d744db`.
Qualified reclaimed allowance1888 bytes,1884 used;292 append bytes remain.
Private RAM2824/3024 bytes. Link, sanitizer, FINAL, menu/heart and packed-boot
checks pass. Those results establish the tested paths, not activation of a
complete custom firmware on this ring.

- Clock, name/display, physical button press-origin capture and stock fallbacks
  have implementations and checked native/component fixtures.
- The planned cold-boot wrapper preserves original service initialization before
  private HID registration. Physical GPIO/timer/short/hold hooks are installed in
  the reviewed package plan; they are no longer missing numeric ports/hooks.
- UART notification send and pairability submission providers are implemented.
  Successful submission does not establish asynchronous completion.
- Menu rotation skips retired gesture and heart-rate pages; manual heart-rate
  requests use the original refusal response. Step counter remains. Shared
  pulse code was not reclaimed. No requested validation/guard was removed.
- Exact package serialization, original-byte differences, strict final linking
  and the real Android parser were checked. No release asset was published.

## Remaining activation contracts

| Path | Actual missing integration/evidence |
| --- | --- |
| Custom UART commands | No installed source adapter calls `pwn_uart_write`. Its9-argument entry cannot replace the7-argument native callback directly. Source epoch and peer must come from a qualified origin; sampled late state does not establish ownership. |
| UART subscription | `pwn_uart_notify_observe` has no installed producer. The SDK CCCD callback supplies no generation cookie. Subscription publishing and serialization through native copy remain unqualified. |
| Lifecycle and readiness | `qring_runtime_lifecycle_produce` has no installed caller. Stack-ready, source-instance chronology and genuine pairable-applied completion remain missing. Timer tick is not such a producer. |
| APP consumer and periodic progress | Queue copying, bounded drain and task-context refusal are tested; actual scheduler/producer ordering, old-source draining and wakeup liveness remain separate requirements. |
| Display and LEDs | Native calls and component fixtures do not establish visible completion, peripheral progress or restoration on a whole running image. Phone-placement SHOW/LIFT and correlated restoration remain separate implementation requirements in PLACEMENT.md. |
| Updater and boot | Stock fallback ABI tests and identical valid-size admission bodies do not prove installed updater reachability, whole-image finalization, loader copying or stock12-to-custom boot compatibility. An OTA file is not a full physical recovery backup. |
| Resource lifetime | Private layout/dirty-fill/overlay tests are available; not every indirect owner, stack/heap lifetime or hardware peripheral interaction is proved. |

See `activation-installation-audit.json` for actual allocated incoming
relocations, `runtime-port/release-status.json` for current component gates, and
`runtime-port/uart-source-contract-review/README.md` for the bounded supplied-SDK
review. General server callbacks do not replace service-specific write/CCCD
callbacks. The SDK examples alone do not qualify the current unit's callback
lifetime or APP serialization.

The supplied vendor-header audit checks both originals against the SDK's exact
layout/ROM-target/build declarations and includes five metadata/length rejection
cases. This establishes consistent declared metadata, not this ring's complete
update/boot transition. Its generic silent-OTA flash map differs from the ring
headers. See `boot-transition-review/REVIEW.md` and `vendor-metadata-checks.json`.

## Phone checks on 2026-11-26

App0.7.9/code36 is now installed and matches the saved APK bytes. Read-only setup
reported `XX:XX:XX:XX:XX:XX`, `RT11C_V1.0`, `RT11C_1.00.12_250610`.
Setup action alignment, Check ring, search start, Done return, app-name-only
notification policy and notification-listener access were verified. The existing
forwarding-off preference was preserved. Stock12 does not activate this app's
custom runtime path, so no ring notification output is claimed. Installation
remains unavailable. Receipt: `analysis/setup-screen/reconnected-0.7.9/installation.json`.
No touch recording, custom firmware activation, approval or flash occurred.

## Android and source-to-target binding

The future release must bind exact hardware `RT11C_V1.0`, source
`RT11C_1.00.12_250610`, target `RT11C_1.04.01_251215`, exact package SHA and reviewed
transport fragment/write mode. A manifest naming those strings does not prove the
stock12-to-stock17-based-custom transition or boot-loader compatibility.

Android0.7.8 introduced the reviewed candidate loader, separately tested with73
fixture checks. The earlier missing-loader observation is preserved as history in
`prior-loader-evidence.json`; it is no longer a current wiring blocker. Updated
current evidence records the actual Android source hashes.

- `FirmwareImage.RELEASES` remains empty. A valid parser result does not approve it.
- `FirmwareCatalog.Entry.candidateAvailable(sourceVersion)` selects only a unique
  reviewed exact hardware/source binding. `loadCandidate` reads a separately named,
  bounded release asset and rechecks its hash/hardware/target/source approval. No
  production release asset or approved hash exists.
- `FirmwareActivity.selectCatalogTarget` clears stale candidates and now uses that
  loader after reference verification. Reference stock17 is never promoted into a
  candidate. Failure, wrong source, ambiguity or old hardware keeps install disabled.
- Existing transfer tests check serialized blocks/ACKs, error states and required
  readback. They do not demonstrate a particular complete package on this ring.
  Final ATT acceptance, whole-image finalization and exact post-reboot identity are
  separate states; readback is required before verification.

No Android approval hash, flag or asset is added by this work. Hardware tools are
unavailable by owner constraint. Their absence is not an offline implementation
gate; physical behavior/restoration limits must remain explicit rather than be
replaced by synthetic test success.

## Evidence to review together

Current runtime source and receipts: `runtime-port/PREPARATION-GATES.md`,
`BOOT-BINDINGS.md`, `SERVICES-INSTALL.md`, `APP-WAKE.md`, `APP-LINK.md`, `NAME-BINDINGS.md`, `GATT-SEND.md`,
`TRANSPORT-BINDINGS.md`, `STOCK17-BINDINGS.md`, `CLOCK-TIMER.md`, `PLACEMENT.md`,
`hid_runtime.c`, `keyboard_adapter.c`, `runtime_bridge.c`, `stock17_boot.c`,
`stock17_app_io.c`, `integrated_boot_check.py` and `prepare.py`.

Android source: `FirmwareImage.java`, `FirmwareCatalog.java`,
`FirmwareActivity.java`, `FirmwareTransfer.java` and `Protocol.java`.

The release evidence checker checks artifact consistency and refuses incomplete
production evidence. Its fixture acceptance is serialization testing only; it
never grants installation approval and never writes a firmware artifact.

## Run the evidence checker

Use `/usr/bin/python3.13 release-integration/verify_release.py` from this image-layout
directory for the current-object audit. It exits1 while blocked and never approves
installation. `check_verify_release.py` exercises temporary coherent artifacts,
15 rejection cases and the real Android parser; its fixtures remain unapproved.

For an eventual real package, pass a JSON manifest containing exactly `hardware`,
`source_version`, `target_version` and `artifacts`. The three artifact roles are
`object`, `elf` and `package`, each with a filesystem `path` and lowercase64-digit
`sha256`. Use the exact identity/source/target strings above. The checker snapshots
each artifact, verifies hashes and current production/source receipts, reproduces
the ELF with the actual bounded linker, compares the package with the actual pure
serializer, then compiles/runs the real Android parser on a source snapshot.
A coherent synthetic ELF/package can pass serialization; a mismatched production
object, incomplete activation, missing source-transition evidence or absent exact
Android binding remains blocked. Unknown approval flags are rejected.

`current-evidence.json` and `evidence-checks.json` are historical receipts. The
preferred production object is now `64e090b50153fba75b661223cd2564c185d3a25eb7fe5c37b653edeb8898c02b`;
its actual ELF/package checks are in `preferred-artifact-checks.json` and
`preferred-manifest-checks.json`. The latter correctly refuses release approval.
The reviewed plan contains23 patch records and15 replacement calls. The
integration blockers require real source/evidence; fixture success and manifest
flags cannot turn them off.

## Source-version admission checkpoint

The preserved stock12 and stock17 admission bodies are identical118bytes,
with matching size/staging/base literals. image-layout/check_source_admission.py
passes12 actual native valid-size cases across both sources, including the
maximum147536-byte package. This closes valid-size admission only. It does not
prove whole-image validation, final installed updater callbacks, loader copying
or boot compatibility. See source-admission-checks.json for pins/substitutions.
