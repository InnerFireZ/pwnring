# Current stock17 step menu identity and retirement boundary

**Step page is 2. Qualified reclaim remains 0 bytes.** This is a bounded offline
identity assessment, not a deletion proposal or approval. Original stock17 SHA256
is `2d0f480efde36a17bdd1896020fff2a4f2b3105da72077b1d0b9664a29aaf1c2`;
supplied QRing APK SHA256 is
`7199703c7c857b849675272fb8dca7ecfbe0b5b19d7f4650f64536d69ac902a1`.
No old-ring offset, live operation, ROM body, security/lifecycle work or canonical
source change was used.

## Named phone framing association

The supplied APK's `BeanFactory.createBean` maps command72 (`48` hex) to
`TodaySportDataRsp`. Both `QCDataParser.parserAndDispatchReqData` and
`parserAndDispatchNotifyData` call the decoder with
`Arrays.copyOfRange(frame, 1, frame.length - 1)`: command and checksum are removed.
The named decoder passes its first three payload bytes to `setTotalSteps`.
The actual extracted `BLEDataFormatUtils.bytes2Int` decodes them big-endian.
Thus today's named step count is wire frame bytes1..3, big-endian24.
Five compiled tests of that exact extracted method pass. REA/JADX source,
artifact identities and evidence IDs are in `phone-framing-evidence.json`;
earlier named decoder/constant evidence stays in `phone-evidence.json`.

The already-mapped stock serializer `82af8c` calls getter `831a46` at `82af9a`,
keeps its result in R7, then writes command48 and R7's bits16..23,8..15,0..7 to
frame bytes1,2,3. Its exact corresponding instruction bytes are pinned in
`check_identity.py`. This closes the earlier wire-offset/byte-order gap.

## Five ordinary application functions in this chunk

| Function | Established fact |
| --- | --- |
| `831a46..831a4e` | Eight-byte Thumb leaf: literal `831be8=20bb04`, add12, load word at+4, return. The named step counter source is therefore `20bb14`. |
| `8387d8..838a26` | Shared ordinary renderer. Its actual inline switch table has index2 -> `8388f2` -> BL `831a46`. The step value is passed as uint16 to the shared integer formatter. Other indices remain clock/battery/measurement/other UI paths; the whole renderer is not step-only. `83885c` is mid-function, never an entry. |
| `838a58..838ac8` | Copies/clears the pending12-byte UI records and dispatches cause0f to renderer `8387d8`, with the record's signed16-bit first argument as page index. Cause0e takes the ignored path. |
| `838aca` | Existing UI publisher copies its page argument into the record and requests the ordinary event. The tested new-record path executes through its return at `838af6`. Same-cause coalescing is not a new qualification claim. |
| `83b1a8` | Actual stock tap with current page1 increments it to2, stores `20dbc1=2`, and calls publisher with cause0f/page2. The selected test then consumes that record and observes the step getter and renderer. Existing broader menu tests remain separate. |

The previously qualified stock byte-switch helper `83e8fc` is reused unchanged.
Inline table data is decoded using that actual helper, not treated as Thumb
instructions. This corrects the old `838a58 ignores cause0f` interpretation.
Actual menu -> publisher -> consumer -> renderer -> getter execution confirms
the corrected route; adjacent cause0e is a negative control.

## Tests and limits

```sh
/usr/bin/python3.13 analysis/r11c-1304-stock/step-removal-review/check_phone_framing.py
/usr/bin/python3.13 analysis/r11c-1304-stock/step-removal-review/check_identity.py
```

PASS: two actual-source framing checks, factory/field association, five compiled
APK byte-order vectors, and16 native executions (five getters, five original
menu taps, five consumers and one negative control). Values include0,1,1234hex,
123456hex andffffffff. SP, saved registers and lower/upper stack redzones survive.
The UI's uint16 truncation is observed, not changed. No APK or sensor is run.

All RAM/events are synthetic. ROM byte copy/zero boundaries are modeled without
loading or executing ROM bytes. Charging/mode/uptime values, event publication
and LCD format/send boundaries are explicit substitutes; the native menu,
publisher, consumer, switch, renderer and getter execute. Actual display output,
timing, sensor behavior, whole boot and scheduler liveness are not proved.

## Why no bytes are qualified yet

The getter's eight direct BL callers are `82af9a`, `82b08c`, `82c7fc`, `8309a0`,
`830b46`, `830c5e`, `830c66` and `8388f2`. Their data-production, persistence,
reset and retained-feature dependencies have not been closed. Returning zero
from this getter is not justified as a safe whole-counter retirement merely
because the field now has a name.

The step-only renderer case `8388f2..8388fc` is10 raw bytes:
`f9f7a8f8054601224ee0`, SHA256
`19b734f642b5199f86997bfe661002547675fad74e0ff5d78c32625926ecbb20`.
The getter is8 raw bytes, SHA256
`6dbdd57a8b1d145a78138ef810939e04e4a86e571b9027c5c2f5b7e7637d9aa8`.
Neither is an allowed overwrite range: no complete entry/refusal ABI,
branch/address/literal ownership closure and poisoned retained-feature comparison
is supplied for deletion. Gross18 bytes would not close the419-byte deficit
even before necessary entry stubs/menu handling. No shared renderer, clock,
sensor, measurement timer, battery, oxygen, charging, updater or HID range is
claimed free.

Precise next evidence gap: identify the writers/initialization and retained
consumers of step word `20bb14` from its current activity-state source, beginning
with the existing getter callers above. Any future menu retirement must update
the already-adopted heart-skip helpers to skip2 as well, normalize saved2 on wake,
preserve saved/current12 and the existing0/4/6 handling, and recheck the complete
cycle on the exact final helpers. This chunk does not edit those helpers or
claim their future behavior. No range or installation approval is requested.
