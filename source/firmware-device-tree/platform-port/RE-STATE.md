# R11C platform ports: bounded mapping and ARM checks

Goal: map stock RT11C1.00.17 display, physical-button and IO/GAP boundaries while
preserving normal boot/charging/UART/OTA. No production source or firmware image
was changed. Old RT11CR hardware remains offline-test-only.

Artifact: `firmware/original/R11C_1304/RT11C_1.00.17_251215.bin`, SHA256
`2d0f480efde36a17bdd1896020fff2a4f2b3105da72077b1d0b9664a29aaf1c2`.
File/virtual bias0x825fb0. Admitted flash-only analysis ELF SHA256
`3955ee80fa1b4c966bf6b53e60c5cd0e92aa605b0ef92e7f38bc5c97a8146144`.
REA/Ghidra12.2 ephemeral context; no annotations/patches; evidence exported to
`native-evidence.json` and owned context closed. Ghidra failed on switch-containing
or undiscovered functions; raw Thumb instructions and isolated ARM execution were
used without relaxing architecture or claiming failed decoding proves absence.

## Established boundaries

- `83af72(frame,length)` forwards the caller's R1 length to emitter83b3f6. Stock
  caller83b17a loads16 before BL83b17e. The emitter zeroes20 stack bytes, prefixes
  55aa, copies16 input bytes, and submits18 bytes to peripheral40012000 through
  83b39c. There is no length validation inside this vendor wrapper; callers must
  supply exactly16. Input bytes and neighboring memory remain unchanged in checks.
- Orientation flag20dbc5 reverses the five digit positions and transforms segment
  bits through83b26a: lower/upper three bits swap, bit6 stays. Color/marker/brightness
  bytes remain intact. This proves the byte ABI, not physical LED color or rendering.
- App task826804 creates a32-entry eight-byte IO queue and64-entry one-byte event
  queue. At826878 it forwards two words to82cfd6 after an event-type2 wakeup.
  Stock dispatch reads `type:u16,subtype:u16,data:u32`. Type0 forwards the exact
  eight-byte message to82ced8; type14 to82d1f6; type17 is ignored; type25 callsROM129ee.
  Type14 is the app's protocol/wristband dispatcher, not the SDK's UART enum3.
- Preserve both queue handles208758/20875c, button bytes208594..208596, orientation
  20dbc5, link state209bdd, stock callback209c10, and BootOnce20df68..20e030. None is
  custom state. The candidate tail from the parent RAM budget is still unbound.

## Physical hooks versus shared APIs

Only BL sites inside the actual physical poll83b49a are physical evidence:

| Call site | Target | Meaning |
| --- | --- | --- |
| 83b4f8 | 83b1a8 | Short press; cause0xf when screen check is nonzero, otherwise0x11 |
| 83b4dc | 838aca | Hold; count7 yields0x12, count19 yields0x13; polling250ms |
| 83b506 | 838aca | Other release state5/cause0x11; do not classify as hold |

Shared83b1a8 and838aca also serve stock page/display calls. Hooking their entire
functions would turn programmatic page changes into physical payload triggers.
The fixture checks intermediate hold counts and release-after-hold produce no
extra short press. No patch or replacement call was installed.

## GAP route implications

Actual stock inline switch83e8fc was executed from82ced8. The complete observed
route table and argument fixtures are in `stock-port-checks.json`.

- Subtype2 goes82cc4e (connection state), subtype5 goes82cab2 (authentication).
- Subtype10 calls83c6a8(conn,1): vendor `GAP_ACCEPT=1`, rejection2. Stock fallback
  therefore accepts Just Works. New physical-window policy must intercept it.
- Subtype6 gets a display key through83c660, then confirms through83c6be(conn,1).
- Subtype7 calls83c676(conn,888888,1). New no-display policy must reject unexpected
  input/display/numeric/OOB flows rather than forwarding them to stock behavior.
- Stock confirmation wrappers call4926 with base3601 (literal83ca20): get-key3603,
  input3604, Just Works3606, display-confirm3607. These argument/selector facts do
  not verify the active indirect dispatcher, authentication activation or its
  completion semantics. The pairing specialist keeps those HAL bindings unbound.

The vendor SDK primary definitions corroborate the message names in
`sdk/inc/bluetooth/gap/gap_msg.h`, and confirmation values in `gap/bt_types.h`.
This is not proof every SDK source function matches this shipped image.

## Reproduce and limits

```sh
/usr/bin/python3.13 analysis/r11c-1304-stock/platform-port/check_stock_ports.py
```

41 cases pass:12 display/orientation/color/running combinations,5 IO routes,
13 GAP subtypes,7 physical-button fixtures and4 confirmation argument/status cases. Stock wrapper/emitter, glyph
transform, dispatcher and switch instructions execute. ROM copies/clear/logging,
SPI/peripheral send, timers and downstream action callees are explicit substitutes.
No radio, actual LCD/LED, controller completion, full boot, charging or independent
recovery was tested. `port-map.json` has raw byte spans and address conventions.

No deployable R11C C port was added: brightness/global bindings, new policy/runtime
ABI, keyboard attribute permissions, actual timer/controller and complete state
initialization remain unverified. A partial guessed port would conceal those gaps.

## Flash pressure, without a firmware image

`flash-budget.json` records Cortex-M0+/Thumb1 objects with existing compiler flags.
Stock ends8471cc; reviewed84a000 ceiling leaves11828 append-only bytes. Legacy
component allocated-section sum8508; substituting isolated no-display policy/ports
and activation coordinator gives an unlinked sum9498. This is not a final fit:
placement/branch veneers, ABI integration, actual R11C port changes and full link
are still pending. No R12 reclaimed regions are accepted for R11C.

Measured ARM sizes: current legacy runtime2056bytes, isolated no-display security
state84bytes. The current runtime embeds the older security state, so the parent
must measure the actual integrated runtime again. Object/source hashes and sections
are recorded; no OTA package, full linked firmware or hardware update was produced.

**flash_ready=false**. Next: integrate verified call-site wrappers and corrected
policy only after real completion/private-RAM/recovery gates; rerun full link,
initialization/charging/button/display regressions before any controlled flash.
