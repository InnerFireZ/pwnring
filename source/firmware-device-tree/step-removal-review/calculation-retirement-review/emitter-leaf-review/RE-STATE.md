# Two dedicated step leaves: observed dead after accepted guards

No retained caller or uncertain literal ownership was found in this bounded
two-function pass. This is **conditional static closure**, not nonexecution in
a sample run, whole-program computed-reference proof or production approval.
Original stock17 SHA256 and the frozen prior676-byte guard-contract SHA256 are
pinned in `check_unreachable.py` / `unreachable-checks.json`.

The only real external caller of emitter `83f068` is BL `83f3a6`, inside the
already retired `83f254..83f3d0` calculation range. The only real caller of
weighted leaf `83f8e8` is BL `83f0da` inside that emitter. Fixed-point propagation
therefore marks the emitter, then the weighted leaf, dead after the exact prior
48-byte/20-byte guard replacements. No address word or ADR points into either
candidate; no external PC-relative load reads their code or owned pool.

The apparent BLT `83f0e0 ->83f0b4` is the low half of literal word `20dbe8`,
immediately after emitter POP-PC. Its exact complete word and all actual literal
consumers are checked explicitly. It is not an unexplained executable ingress.

| Component | Whole code / owned pool | Maximum whole-range bytes |
| --- | --- | ---: |
| Emitter | `83f068..83f0e0`,120 code bytes | 120 |
| Weighted leaf | `83f8e8..83f900`,24 code bytes; sole-owned pool `83f900..83f904`,4 bytes | 28 |
| Total | Both starts and ends four-byte aligned | **148** |

Emitter pool `83f0e0..83f0e8` is **excluded**: these eight bytes are an unchanged
neighbor guard in the accepted676-byte contract. The weighted pool is loaded
only by its own `83f8e8` entry. Adjacent `83f8e4` pool and `83f904` peak entry
remain guarded. Exact hashes, original bytes and neighbor pins are in the JSON.

## Entry treatment for independent root review

Whole-range reuse needs no retained entry under the observed dead graph, but
requires root acceptance of that bounded closure and final-image rechecking.
It is the maximum148-byte option, not an implicit permission to overwrite.

Alternatively, retaining a two-byte BX-LR at each entry leaves144 raw interior
bytes, or **140 bytes when each interior allocation starts four-byte aligned**:
`83f06a..83f0e0` (118 raw/116 aligned) and `83f8ea..83f904` (26 raw/24 aligned).
Required original entry bytes are `f8b5` and `0549`; proposed defensive entry
bytes would be `7047`. These preserve incoming R0 and touch no stack. They are
**not ABI-equivalent** to the originals' variable results; there is no observed
live return consumer after guard retirement. No blanket zero-return is proposed.
This alternative is also unapproved.

Independent `83f8bc` / `83ebd0`, shared driver, numeric helpers, mixed output
storage and all drains/cadence/total consumers stay intact. No new function or
unrelated feature was analyzed. No RAM capacity is inferred.

Reproduce:

```sh
/usr/bin/python3.13 analysis/r11c-1304-stock/step-removal-review/calculation-retirement-review/emitter-leaf-review/check_unreachable.py
```

PASS: whole-image targeted branch/ADR/PC-load encodings and every byte-aligned
32-bit address word; two-stage dead-reference fixed point; exact pool ownership
and existing guard preservation. No fixture nonexecution is used as evidence.

Limits: arbitrary computed ingress is not globally disproved. Actual final ELF
and new code must introduce no references into chosen ranges. Prior guard
approval, final placement, intended step-menu removal and all release gates
remain required. No packing/canonical edit, firmware output or device action;
`qualified_reclaim_bytes=0` pending root review, `flash_ready=false`.
