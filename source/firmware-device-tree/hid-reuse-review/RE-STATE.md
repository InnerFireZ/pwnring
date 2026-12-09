# Current R11C stock17 HID reuse feasibility

The existing stock17 HID service has **no Keyboard/Keypad Usage Page 0x07
report**. Reusing an existing eight-byte keyboard value cannot remove the new
keyboard attribute table: that value is absent from both ReportMaps selected by
the original current-ring application. No size saving is qualified by this route.

Scope: local original R11C_1304 stock17 only, no production edits, device/ROM
operations, report sending, lifecycle/authentication investigation or execution.
`flash_ready=false`. The separate previously blocked work remains untouched.

Original: `firmware/original/R11C_1304/RT11C_1.00.17_251215.bin`, SHA256
`2d0f480efde36a17bdd1896020fff2a4f2b3105da72077b1d0b9664a29aaf1c2`.
File offset = virtual address minus `0x825fb0`. Static Capstone and a bounded HID
short-item decoder provide the evidence; no decompiler/database was opened.

The actual stock17 initialization calls `83a964` at `82d822`. That registration
passes table `845b38` to `83c008`, with the read callback `83a7a1` from callback
word `845e2c`. The 27 attribute records have stride28; service index0 contains
UUID1812. All indices below are **service-relative**, not absolute ATT handles.

| Value index | Role | Reference descriptor index | Report ID/type | CCCD index |
| --- | --- | --- | --- | --- |
| 4 | Main Report2A4D | 6 | 1/input (`01 01`) | 5 |
| 8 | Report2A4D | 9 | 1/output (`01 02`) | — |
| 11 | Report2A4D | 12 | 1/feature (`01 03`) | — |
| 24 | Consumer Report2A4D | 26 | 4/input (`04 01`) | 25 |
| 17 | Boot Mouse Input2A33 | — | boot mouse | 18 |

ReportMap2A4B is index14. Its actual read callback branches at `83a7b8/83a7ba`
to `83a7f6`. The selector check at `83a7fa` chooses these two maps:

| Selector | Map address/length | Declared input bits, excluding Report ID |
| --- | --- | --- |
| !=2 | `845a00`,147 bytes | ID1:48 bits; ID4:24 bits |
| ==2 | `845a93`,163 bytes | ID1:56 bits; ID4:24 bits |

Neither map sets Usage Page07. Their main fields use Button/Generic Desktop or
Digitizer/Generic Desktop pages; ID4 uses Consumer page0C. Neither table contains
Boot Keyboard Input2A22 or Boot Keyboard Output2A32. Eight bytes in some sender or
capture would therefore be insufficient to establish keyboard interoperability.
This review describes the advertised report format, not native sender lengths.

Reproduction: `python3 analysis/r11c-1304-stock/hid-reuse-review/check_hid_reuse.py`.
It passed the original hash, native registration/read-branch/literal assertions,
27 records, all four Report References and complete decoding of both maps.
`hid-reuse-checks.json` preserves exact map bytes, hashes and decoded fields;
`current-stock17-sites.txt` preserves the relevant instruction ranges.

Do not remove owner matching, CCCD gates, neutral reads or queued key release to
make a reuse adapter fit. Changing this stock ReportMap/table would be a separate
implementation with fresh integration obligations; this review proposes none.

The current live unit's stock12 ReportMap remains unverified. Existing identity
UI receipts establish R11C_1304/stock12, not its HID metadata. The older
`analysis/direct-gatt-result.json` targets a different MAC and the historical
`gesture-deep/hid/` evidence targets RT11CR; neither supplies current offsets or
format evidence here. No additional live capture is needed to reject this
proposed **stock17-image** size shortcut. No runtime/host delivery was tested.
