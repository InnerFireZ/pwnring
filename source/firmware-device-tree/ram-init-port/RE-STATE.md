# Private RAM initialization fixture · 25 November 2026

Scope: isolated ARM fixtures and evidence only. No Android, shared firmware modules,
platform-port files, device, radio, REA database or original BIN was changed.
Binary-reverse verification chunk used local Capstone/Unicorn; no new native
analysis context was opened. The imported firmware reference did not expand scope.

## Established for new R11C stock 1.00.17

[check_ram_init.py](check_ram_init.py) pins the original package SHA-256
`2d0f480efde36a17bdd1896020fff2a4f2b3105da72077b1d0b9664a29aaf1c2`.
The original remains mode0444 with that exact hash before and after execution.
[ram-init-checks.json](ram-init-checks.json) records the experiment and source hash.

Actual stock Thumb instruction `0x826466: ldr r1,[pc,#0x2c8]` reads the BSS length
at flash `0x826730`, file offset `0x780`. Its destination literal is at `0x826734`.
The proposed experiment changes **one uint32 dataword in Unicorn flash memory**:
`0x5814 → 0x64ac`. No changed package or OTA image is written.

| Region | Start | Exclusive end | Bytes |
| --- | --- | --- | ---: |
| Reserved application globals | 0x207c00 | 0x20ec00 | 28672 |
| Stock BSS | 0x208754 | 0x20df68 | 22548 |
| BootOnce overlay | 0x20df68 | 0x20e030 | 200 |
| Candidate anchor | 0x20e030 | 0x20e038 | 8 |
| Alignment gap | 0x20e038 | 0x20e040 | 8 |
| Candidate state capacity | 0x20e040 | 0x20ec00 | 3008 |
| Current compiled state, hypothetical placement | 0x20e040 | 0x20e87c | 2108 |
| Remaining before external queue/ports | 0x20e87c | 0x20ec00 | 900 |

The expanded zero range includes the future BootOnce area and private tail.
Stock overlay loading restores the exact200 BootOnce bytes before they are used.
Across three distinct dirty-RAM fills, the baseline and proposal have identical
stock initialized bytes after overlay loading. The proposal clears the entire
3024-byte private tail, while the baseline leaves it uninitialized.

The fixture then places an explicitly synthetic cookie/pointer anchor and opaque
state pattern throughout the entire remaining capacity. Actual stock overlay
selection0/1/2, BootOnce reload, same-overlay idempotence, invalid indices3/ffffffff,
and actual UART registration at0x82dc78 preserve the pattern. The Scene_B/C data
copies are empty; their destination at0x20e030 causes no writes.

The stock-owned UART callback at0x209c10 remains0x82d065, including unchanged
neighbors. Lower/global and256-byte heap-boundary redzones remain unchanged. The
fixture rejects an artificial one-byte heap overrun control. This rejection is
a harness assertion, not a stock-ROM protection mechanism.

Only ROM memcpy0x3f848, zero0x3f914, memcmp0x3f7a8 and successful server_register
0x83c008 are modeled. Stock initializer/overlay/UART wrapper instructions execute
unchanged. Every call has a10000-instruction budget; unexpected ROM calls or
private-tail writes fail the fixture.

## Current runtime ABI comparison

The independent runtime agent's [layout-m0.o](../runtime-port/layout-m0.o), SHA-256
`39cbf0a8e123b0857e2c8b260e318c39e3e3ee20ada9b15035d3a0ad3613e611`,
supplies ARM32 ELF constants: state2108 bytes/alignment4, anchor8, copied event36.
The script reads these constants and checks fit/alignment without modifying the
object or executing the custom runtime. The900-byte remainder excludes the
external copied-event queue, queue metadata and producer/port storage. Their final
placement still requires integration review.

## Old RT11CR target: offline only

[map_old_offline.py](map_old_offline.py) separately pins the old1.00.09 original,
SHA-256`3f27c47d5ab829ad768e4f4dcfb2aa5153f36dcbb1e3defd721520920ce5a3fb`.
It executes the old initializer and overlays, then stops at the RAM-layout API
before executing it. The observed arguments request28672 global bytes,29696 data
heap bytes, and0 shared cache. See [old map](old-offline-ram-map.json).

Old stock BSS is0x2089c8..0x20e8a0; BootOnce is0x20e8a0..0x20e968. Only664 global
tail bytes remain. An8-byte anchor followed by aligned state would leave656 bytes,
so neither legacy2056 nor current2108-byte state fits. A reviewed heap allocation
or separate RAM-layout change is required. **New state address0x20e040 is inside
old stock BSS and must never be transplanted.** Old callback0x209e84 remains stock
owned according to the parent's earlier registration evidence; this optional map
does not execute old UART registration or rebind that slot.

## Reproduce and remaining gates

Run with installed `/usr/bin/python3.13`:

```sh
/usr/bin/python3.13 analysis/r11c-1304-stock/ram-init-port/check_ram_init.py
/usr/bin/python3.13 analysis/r11c-1304-stock/ram-init-port/map_old_offline.py
```

Use `check_ram_init.py --self-test` to avoid rewriting its receipt. No script emits
a firmware/ELF/OTA image. New runtime state ownership remains a candidate: full
indirect RAM/IRQ/task ownership, integrated hooks/queues, charging/display boot,
ROM/controller behavior, independent recovery and real hardware are untested.
`flash_ready=false` for both models. Old hardware has no live-test authorization.
