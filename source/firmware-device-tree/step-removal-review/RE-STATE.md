# CURRENT: small 28-byte offline proposal; larger path is shared

`RETIREMENT.md` and `retirement-checks.json` close the small producer's actual
caller ABI/type1 dependency. The offline proposal retains `831a84:5849 -> 7047`
and offers only `831a86..831aa2`:28 raw bytes,26 with start aligned4 or24 with
conservative four-byte rounding. Forty original/stub comparisons (80 native
executions) pass with the interiors poisoned. Requires root review; no canonical
capacity or image is changed. Complete step retirement/menu skip is not claimed.

The larger upstream/XYZ paths remain shared with charging, independent outputs,
sensor data buffering and ordinary actions. No larger algorithm range emerges
from this five-function chunk. Stop this branch; do not recursively delete shared
initialization, aggregation, history, timers or sensor-bus code to meet the gap.
`flash_ready=false`.

---

# Previous checkpoint: direct step producer found; no reclaim range qualified

Next bounded producer chunk: `PRODUCERS.md`, `producer-reference-map.json` and
`producer-checks.json`. Actual producer entry is `831a84`, including the LDR
prefix before its PUSH at `831a86`. It updates only step word `20bb14` in the
tested cases, clamps to99999, then calls shared history helper `83fc30` with
type1/delta. It forwards that helper's return value. Its sole observed external
BL is `83315e`; the caller continuation and history-helper contract remain
unqualified. Shared initialization/reset/aggregation handles other fields/modes.
Qualified reclaim is still **0 bytes**. No canonical change. `flash_ready=false`.

---

# Previous checkpoint: page 2 identity qualified; no reclaim range qualified

The next bounded chunk closes phone framing/byte order and native menu identity.
See `IDENTITY.md`, `phone-framing-checks.json` and `identity-native-checks.json`.
Page 2 is now tied to the named supplied-APK step decoder through actual
getter/menu/publication/consumer/renderer execution. The counter word is
`20bb14`; the getter is `831a46`.

Important correction to older menu notes: consumer `838a58` dispatches cause
`0f` to renderer `8387d8`; cause `0e` is ignored. The inline switch table and
actual native execution establish this. No old negative interpretation is used.

Qualified reclaim remains **0 bytes**. Getter callers/data producers and the
retirement behavior of the shared renderer are not fully owned. No canonical
code, packing, APK, device or original image change. `flash_ready=false`.

---

# Historical initial bounded chunk

Result: **0 qualified reclaim bytes; no menu page identified.** No canonical
source, packing, APK, original, device or firmware image changes. `flash_ready=false`.
The measured complete-build space deficit supplied by root makes the user's
conditional step-removal authorization applicable, but does not establish range
ownership or permit guessing a page.

Artifacts are current R11C stock17
`firmware/original/R11C_1304/RT11C_1.00.17_251215.bin`, SHA256
`2d0f480efde36a17bdd1896020fff2a4f2b3105da72077b1d0b9664a29aaf1c2`,
and supplied `QRing_1.0.0.35_APKPure.apk`, SHA256
`7199703c7c857b849675272fb8dca7ecfbe0b5b19d7f4650f64536d69ac902a1`.
Stock address minus file offset is `825fb0`; code is Thumb. No old-ring offsets
or old-ring protocol observations establish any mapping here.

Tool choice: retain matching current-stock exports, Capstone instruction checks
and isolated Unicorn dispatcher checks; use REA/JADX for the named phone classes.
No fresh Ghidra project, native ROM analysis, live operation, authentication or
lifecycle work was needed. REA evidence IDs and exact method text are saved in
`phone-evidence.json`. Originals remain unchanged.

## Named supplied-phone evidence

`com.oudmon.ble.base.communication.Constants` contains:

- `CMD_GET_STEP_TOTAL_SOMEDAY=7`.
- `CMD_GET_STEP_SOMEDAY_DETAIL=67` (`43` hex).
- `CMD_GET_STEP_TODAY=72` (`48` hex).

`ReadTotalSportDataReq` constructs command7. `TotalSportDataRsp.acceptData`
explicitly calls `setTotalSteps`, and also decodes calories, distance, sport and
sleep duration. `ReadDetailSportDataReq` constructs the named detail command43.
`TodaySportDataRsp.acceptData` calls `setTotalSteps` on its first three data bytes,
then running steps, calories, walk distance and sport duration. These are named
primary protocol anchors, not proof of this ring's menu page.

## Five relevant native functions and current result

| Function | Evidence/status |
| --- | --- |
| `82b972` ordinary command dispatcher | Actual7 route reaches default handler `82acd8`;43 reaches shared `82aeb6`;48 reaches `82af8c`. Default handling is not assumed unsupported. Other command branches are not a step-removal proposal. |
| `83e8fc..83e916` inline switch helper | Actual count/default/byte-offset dispatch executes in the three route checks; inline table bytes are data, not instructions. |
| `82aeb6..82aee4` request-queue helper | Copies16 bytes into a shared ten-slot ring, updates index and posts event338 hex. The same dispatcher route also admits other command families; this is not step-only algorithm/storage. Its copy and event callees are not analyzed here. |
| `82af8c..82b004` today-response serializer | 120 code bytes. Gets its first24-bit value from `831a46`, then other values from `831c3e`, `831c44`, `831a56`, builds48 response/checksum and submits through shared UART. It exits via shared epilogue `82a8d8`. No entry-refusal ABI, interior-reference closure or dedicated getter/storage ownership is qualified, so none of these120 bytes is counted. |
| `83afe6..83b184` existing shared measurement renderer export | Previously qualified page3/page7 paths remain heart/oxygen. This export does not identify a step page. Shared LCD/charging behavior must remain. |

The known menu sequence does not identify page2 or5 by elimination. No skip,
saved-page, wake or cold-default change is proposed without a named-to-native
step association. No shared time/battery/oxygen/display/charging/updater/custom
HID function or literal pool is offered for reclamation.

## Checks and stopping boundary

```sh
/usr/bin/python3.13 analysis/r11c-1304-stock/step-removal-review/check_mapping.py
```

PASS: three actual current-stock dispatcher/switch routes for7/43/48, original
and APK SHA pins, immutable synthetic request frames and named constant checks.
The ordinary pre-dispatch helper `82e24a` is substituted with return0 when called;
all destination bodies are stopped before execution. No peripheral, sensor,
native ROM or external operation executes. The separate static handler observations
above do not establish sensor behavior or hardware output.

Next concrete boundary, if root approves another chunk: inspect getter `831a46`
and establish its data ownership, then match that source against an ordinary
current-page renderer. The phone parser's framing/byte-order association also
needs validation before naming this getter conclusively. Its three companion
getters are deferred, not inferred step-only. Only after identity is established
can entry failure ABI, all incoming branch/address/literal references, neighboring
data and cold/retained-feature tests qualify any exact overwrite range.

The current chunk stops with0 qualified bytes and no arbitrary-range contract.
