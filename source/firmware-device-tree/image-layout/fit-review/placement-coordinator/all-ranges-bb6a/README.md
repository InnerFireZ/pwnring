# Combined retired-range diagnostic: exact bb6a

The pure placement-module candidate fits with **300 bytes of actual append
headroom**, before staged bridge/adapters or state allocation. This is a
diagnostic allocation result, not working or approved ring firmware.

Input object SHA256:
`bb6a7589389874eca684e035f79edd439e59fa09d9b218235d66b5083410b256`.
Diagnostic ELF SHA256:
`4787c1d22c08a436203994ef27f6ede35d3f1ff7f60c22eb71ac5967a9302773`.

Root's `callback-range-review.json` and `sender-range-review.json` permit this
fixed-range experiment only. Their hashes and both exact contract hashes are
recorded in `receipt.json`. Original range/neighbor/stub bytes and the prior
legacy service registration returning255 are mandatory checks. First four old
sender entries preserve incoming R0; the final neutral sender returns0. All eight
additional retained entry patches are listed explicitly; no blanket zero-return
replacement is used.

The three callback holes select386 bytes as in the earlier44-byte-headroom
experiment. Five sender holes additionally select whole compiled sections:

| Range, end exclusive | Whole input sections | Selected bytes |
|---|---|---:|
|829cee..829d22|button_short, pwn_ota_write|52|
|829d24..829d4c|button_release|40|
|829d4e..829d9a|stock17_app_io|72|
|829d9c..829dc4|runtime_anchor_port|40|
|829dc8..829dfc|runtime_queue_wakeup_request|52|

Actual sender selection is256 of260 raw bytes. This exceeds the conservative
252-byte estimate because the first slot holds naturally two-byte-aligned Thumb
sections through its end. Every compiler input alignment is preserved; none is
reduced. The four-byte-aligned APP IO section begins at829d50 and leaves four
unused bytes across that hole.

Strict validation checks M0+/Thumb mappings/instructions, original SHA and all
range pins, immutable flash, load segments, no undefined symbols and the exact
600-byte queue at20e87c. All31 production roots, both staging exports and every
global function export remain. There is no extra GC, ICF, helper substitution,
feature reduction, new target storage or native adapter. Retained callback table,
generic sender and all entry-stub bytes are excluded from ELF payload placement.

Run the bounded experiment:

```
/usr/bin/python3.13 analysis/r11c-1304-stock/image-layout/fit-review/placement-coordinator/check_all_ranges.py
```

The canonical validator still refuses these additional diagnostic sections.
Canonical linker, validator, patch planner, serializer and preferred64e remain
unchanged. No serializer/OTA or approved asset was emitted. The required
operational BLE source/subscription, application ordering/lifecycle/completion,
all-writer bounded display/current-model restoration and stock12-to-custom boot
transition remain unqualified. `flash_ready=false`.
