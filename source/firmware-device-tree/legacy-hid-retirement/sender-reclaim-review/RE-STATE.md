# Retired legacy HID sender interiors

Offline proposal awaiting root review. No canonical packing/runtime edit, image,
device action, or approval is made here; `flash_ready=false`.

Run from the repository root:

```sh
/usr/bin/python3.13 analysis/r11c-1304-stock/legacy-hid-retirement/sender-reclaim-review/check_senders.py
```

The checker accepts only current stock17 SHA256
`2d0f480efde36a17bdd1896020fff2a4f2b3105da72077b1d0b9664a29aaf1c2`
and the existing retirement contract SHA256
`f1da2f8127b665902f46bb454106317a9abf2ae3d9c8fbf83a8e217d0a9c2f27`.
That contract's `83a964:3eb51549 -> ff207047` registration stub must remain
installed. This proposal requires cold initialization with old service ID 255
and old subscription flags `20db9a/20db9b` zero; it does not qualify a hot patch.

The machine-readable `sender-contract.json` pins these end-exclusive ranges:

| Overwrite range | Raw bytes | Retained entry patch |
| --- | ---: | --- |
| `829cee..829d22` | 52 | `829cec:1fb5 -> 7047` |
| `829d24..829d4c` | 40 | `829d22:1fb5 -> 7047` |
| `829d4e..829d9a` | 76 | `829d4c:1fb5 -> 7047` |
| `829d9c..829dc4` | 40 | `829d9a:0eb5 -> 7047` |
| `829dc8..829dfc` | 52 | `829dc4:0eb50c48 -> 00207047` |

This yields 260 raw bytes, 256 bytes if only starts are aligned to four, or
252 bytes when each range's usable length is also rounded down to four.
Capacity is not a linked-placement proof. The last range includes the now-dead
16-byte pool at `829dec..829dfc`. Each overwrite range has an original-byte hash
and file offset in the receipt. The first four stubs preserve incoming R0;
the fifth returns zero. Blanket zero-return stubs for the first four are wrong.

The bounded reference scan checks pointer words at every byte alignment over
the entire file and branch/ADR/PC-load encodings at every complete halfword in
the stock code payload. It finds twelve external BLs, all to retained entries;
eight real internal branches stay inside their respective retired functions.
Two branch-like matches are the pool's pointer data. There are no address words
or ADR encodings into this span. All fifteen observed pool loads disappear:
fourteen lie in reclaimed interiors and `829dc6` is overwritten by the last
retained stub. The twelve observed caller continuations do not depend on
returned condition flags. NZCV remains caller-clobbered, not preserved by this
proposal. Arbitrary computed interior references are not globally disproved.

The regression passes 100 original/stub executions (50 comparisons), with five
R0 values and two initial NZCV states per entry. It checks exact return values,
R1–R12, LR, SP, lower/upper stack redzones, payload and legacy state, and refuses
any native/helper call or write outside scratch stack. Four wrong zero-return
stubs and one missing retained entry are rejected. Two additional cold-service
comparisons poison all five interiors and the pool, preserve service order,
registry, application globals, private arena and heap guards, then exercise all
five retained entries without touching poison or calling the shared sender.

The cold comparisons reuse the existing pinned registration fixture with its
unchanged documented helper substitutions; they introduce no new ROM input or
analysis. `five-senders.txt` records the exact five disassemblies. Neighbor pins
protect `829ce8..829cec`, `829dfc..829e04`, adjacent generic
`83a934..83a964`, and the first 32 bytes of shared sender `83c0d2`.
Neither generic/shared code nor custom keyboard transport is reclaimed.
No hardware behavior or firmware-install readiness is established.
