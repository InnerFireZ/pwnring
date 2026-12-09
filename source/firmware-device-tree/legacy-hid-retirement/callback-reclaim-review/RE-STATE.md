# Current: three callbacks from the already-retired original HID service

The bounded extension yields **392 raw bytes / 388 conservative bytes at four-
byte placement**, qualified for offline packing tests pending root review.
No canonical linker/planner/runtime edits or firmware image were made.

Current stock17 original SHA256:
`2d0f480efde36a17bdd1896020fff2a4f2b3105da72077b1d0b9664a29aaf1c2`.
VA = file offset +825fb0; M0+/Thumb little endian. Analysis uses existing pinned
Capstone exports and isolated Unicorn fixtures, without a new decompiler database,
device, radio or ROM analysis context. Prior restricted workflows remain excluded.

## Exact contract

| Retained entry | Required original bytes | Replacement | Meaning |
|---|---|---|---|
|83a7a0|`f0b585b00b466946`|`042000020a307047`|MOVS4;LSLS8;ADDS10;BX LR: return040a|
|83a842|`f0b5`|`ade7`|B83a7a0: same ordinary attribute-not-found result|
|83a8ac|`ffb5`|`7047`|Void CCCD callback returns without effects|

| Overwrite range, end exclusive | Raw bytes |
|---|---:|
|83a7a8..83a842|154|
|83a844..83a8ac|104|
|83a8ae..83a934|134|

Exact range SHA256 pins, offsets and preserved neighbor bytes are in
`callback-contract.json`. Preserve the **entire adjacent generic sender
83a934..83a964**, original callback table845e2c..845e38, literal pool83a9a8..83a9c8
and existing invalid-ID registration stub at83a964. The three callbacks total404
gross bytes; the larger452-byte estimate includes that retained generic sender.

The prerequisite is the approved cold original-service retirement contract
SHA256`f1da2f8127b665902f46bb454106317a9abf2ae3d9c8fbf83a8e217d0a9c2f27`:
registration83a964 returns255; original mouse/digitizer/consumer service is never
registered; custom keyboard and general GATT remain intact. This is not a new
feature removal. The header region contributes **zero** bytes.

## Three discriminating checks

Run:

```
/usr/bin/python3.13 analysis/r11c-1304-stock/legacy-hid-retirement/callback-reclaim-review/check_callbacks.py
```

1. Exact instruction/stub boundaries and the previously approved observed
   reference closure: callback table words are the only entry pointers; no ADR
   ingress; the write callback's two shared-epilogue branches are reclaimed with
   it. Other apparent branches are proven BL second halves or state-pointer data.
   The existing complete aligned scan and its exact source pin are reused rather
   than rerunning an unchanged broad scanner.
2. **14 ABI cases**: original and stubbed invalid-attribute read/write/void-CCCD
   callbacks, plus refusal of the formerly valid ReportMap attribute. Non-void
   callbacks return documented SDK APP_RESULT_ATTR_NOT_FOUND040a; output canaries,
   application state, SP, redzones and saved registers survive. The original native
   invalid-attribute path loads040a from83a9ac. CCCD is genuinely void in the SDK;
   its caller-clobbered return register is not interpreted as status. The retired
   entry intentionally refuses old valid attributes rather than exposing reclaimed
   data; null-write's old0404 detail is not claimed preserved.
3. **Two new cold comparisons** from different dirty RAM fills, with all reclaimed
   interiors poisoned and read/execute traps installed. The already-retired
   baseline and new stubs have identical application globals, registry prefix,
   retained service registrations/helper outcomes and invalid legacyID255/zero
   old subscription flags. No poisoned callback instruction/data is touched.
   Existing allocator/ordinary public registration/opaque-helper fixture boundaries
   remain explicitly inherited; this is not an actual installed bootloader test.

No concrete unresolved ingress appears in the approved static graph. Arbitrary
computed interior references are not globally disproved; no live hotpatch or
hardware behavior is qualified. Root must review this extension before canonical
packing can accept any range. The source placement coordinator remains separately
gated on native display ownership/current-model restoration and physical completion.

## Sender alternative and fit limit

The five old senders total272 gross bytes. Their first four cold entries preserve
incomingR0; only consumer-neutral829dc4 returns zero, so blanket zero-return stubs
would change the ABI. Even minimum retained entries leave at most260 raw bytes,
insufficient for the measured284-byte gap before coordinator wrappers. They are
not qualified or added to the current range contract.

Against the reported576-byte coordinator and existing292-byte headroom,388 extra
conservative bytes would leave104 bytes **arithmetically**, before adapters and
new section alignment. That is not an actual final-link result. Runtime candidate
source/object/roots and a strict measured placement are still required.
`flash_ready=false`; no approval, asset, OTA or flash action occurred.
