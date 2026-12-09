# Configuration producer classification, chunk3

Five ordinary functions are classified from current stock17 SHA256 `2d0f480efde36a17bdd1896020fff2a4f2b3105da72077b1d0b9664a29aaf1c2`. Twenty focused native cases pass. No configuration generation, observer, source hook, queue/private-prefix allocation, driver or canonical edit is installed. No device action, ROM body, native Bluetooth/authentication/lifecycle caller body is followed. `flash_ready=false`.

## Exact local effects

| Complete function | Actual accesses and return behavior |
| --- | --- |
| `83ae10..83ae18` | `83ae14` stores R0's low byte at configuration byte0 `20dbc0`. It does not normalize the value. R0 remains unchanged; its native `CMP R0,0` sets NZCV before return. No helper or notification. |
| `83ae1e..83ae24` | `83ae20` stores R0's low byte at configuration byte12 `20dbcc`. R0 and incoming NZCV remain unchanged. No helper or notification: this is a silent configuration mutation. |
| `83ae5c..83ae62` | Reads raw brightness level byte `20dbc2` and returns it; no clamp or write. The preceding function ends at `83ae62`; the `PUSH` there belongs to the following predicate. |
| `83ae62..83ae8e` | Read-only predicate using schedule flag `20dbcd`, start/end minutes `20dbce/20dbd0`, and opaque current-minute query `8285d6`. Zero flag returns0 without querying time. With nonzero flag, returns0 inside the inclusive interval, including wrapping intervals, and1 outside. It writes no configuration field and issues no notification. |
| `83aeda..83af3a` | Serializes current configuration to caller-provided R0 buffer bytes2..10. It reads the global fields but does not have a fixed global write destination. Exact complete entry is `83aeda` (`PUSH {R4,R5,R6,LR}`), not the following literal load at `83aedc`. For the tested disjoint output record it leaves global configuration unchanged. |

The serializer maps global byte0 exactly1→output1, other values→2; orientation zero→1 and nonzero→2; zero brightness→1, otherwise preserves its value; output byte5 is constant5; schedule flag exactly1→1, other values→2; minute halfwords become hour/remainder pairs using the existing pure division helper. This is a record-copy/export contract, not a display write or admission/completion result. Its caller supplies the destination: a future binding must retain the appropriate buffer lifetime/disjointness contract, not label all stores in this body as configuration stores. No contrived aliasing inputs are exercised.

Configuration byte12 is independently relevant to logical selection: the already qualified menu body checks it at `83b1d2` and can select numeric page9 before the normal menu path. No semantic name for that page or the byte's upstream command is inferred. A generation hook that watches orientation/brightness alone would miss its silent change. Current page is not written by either scalar setter itself.

The time predicate can change result as supplied minutes advance while stored configuration stays unchanged. Calling it is not itself a configuration mutation. A backend that uses this predicate as effective display policy needs to bind that evaluated policy/time to its producer token or observe the resulting ownership transition; a stored-configuration revision alone does not encode time-dependent policy. The one observed direct predicate caller is `83b51e`; its body/context is not expanded in this five-function chunk.

## Immediate call boundaries

Observed direct branch/pointer inventory from the pinned original:

| Target | Direct caller sites | Fixed entry-pointer words |
| --- | --- | --- |
| Scalar byte0 setter `83ae10` | `83ae9a`, inside already reviewed configuration application | None observed |
| Scalar byte12 setter `83ae1e` | `82c074` | None observed |
| Raw brightness getter `83ae5c` | None observed | None observed |
| Time predicate `83ae62` | `83b51e` | None observed |
| Serializer `83aeda` | `82acba` | None observed |
| Existing orientation setter `83adf8` | `83aeb0`, cold initializer `83b2b6` | None observed |
| Existing brightness setter `83ae2a` | `83aea0`, cold initializer `83b2b0` | None observed |
| Existing configuration application `83ae8e` | `82acac` | None observed |

The native upstream bodies at `82c074`, `82acac`, `82acba` are not followed; the immediate reference does not qualify their context, source identity, serialization or security contract. No restricted caller branch is used as a route to obtain that information.

## Source-owned generation boundaries now supported by stores

The existing orientation/brightness/configuration receipts plus this chunk support a concrete mutation-site list for review:

- Scalar byte0 at `83ae14`, and scalar byte12 at `83ae20`: preserve the exact native store and advance the appropriate source-owned revision for a changed value. Do not depend on a notification that these functions do not issue.
- Orientation `83adfc` (`20dbc5`) and glyph pointer `83ae00` (`20dbc8`): one coherent update spanning both stores, completed before the existing opaque notification at `83ae04`.
- Brightness level/on/off stores `83ae4e`, `83ae52`, `83ae58` (`20dbc2/3/4`): one coherent update spanning all three stores. The earlier native split-read witness proves a final-store-only revision is insufficient.
- Bulk application `83ae8e`: includes calls to byte0 setter at `83ae9a`, brightness at `83aea0`, orientation at `83aeb0`, then direct schedule stores at `83aec0`, `83aeca`, `83aed6`. A source revision protocol must keep this whole application distinguishable from a completed stable configuration, including its nested setters. Its orientation notification happens before the bulk operation finishes; notification delivery is not transaction completion.
- Existing cold stores at `83b2a4` (byte0) and `83b2ac` (byte12) initialize those fields outside the scalar APIs. Source-owned generation/cache initialization must be ordered with the already qualified cold initializer; no authoritative normal frame is fabricated from defaults.

This is sufficient to specify the local mutation adapters' begin/write/commit requirements and preserve native operation semantics. It is not yet a synchronized implementation. No critical section is proposed across opaque notifications, time queries or OS operations. Both render producers must reject or defer an in-progress/mismatched revision, and a frame token must retain the configuration that was actually used, including downstream orientation transformation. Native NZCV observations are recorded for future exact-site patch review, not promoted into a new C ABI guarantee.

The four remaining observed configuration load aliases are `83ae0a`, `83ae18`, `83ae24`, and `83b1a2`. Their bodies are not added after the five-function budget. The finite alias-family classification and actual producer/context synchronization remain open until those sites and the explicit boundary contracts are accounted for. Charging alias closure from chunk2 remains intact: its two concrete flag mutation operations are `828cec` and the silent16-byte clear at `828bf6`; notification12 is not a charging-transition proxy.

## Focused evidence

`check_chunk3.py`: six scalar setter/return/flags cases, two raw getter cases, eight enabled/disabled/inclusive/wrapping time-predicate cases, and four caller-output serialization cases. Only `8285d6` is substituted with controlled valid minutes; its body is not entered. The already known pure divide helper executes natively. Cases check exact writes, source-configuration preservation for readers/serializer, output redzones and native stack/saved registers. No prior whole suite is repeated. `chunk3-checks.json` and `chunk3-functions.txt` pin the exact complete boundaries and immediate references.
