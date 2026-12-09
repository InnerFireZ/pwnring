# Independent derived reader: exact direct footprint

The two reviewed application bodies **do not directly read coefficient bytes
`0x20dbe1` or `0x20dbe2`**. Their only explicit global store is the16-bit derived
accumulator at `0x20dbe4`. This is a direct-body result, not proof of opaque
callee effects or retirement approval. The caller also has an observable R0
return; “one accumulator store” must not be relabeled “no other output.”

Original stock17 image SHA-256:
`2d0f480efde36a17bdd1896020fff2a4f2b3105da72077b1d0b9664a29aaf1c2`.
Address bias is `0x825fb0`. Two functions reviewed; no additional helper body or
ROM body was analyzed/executed. Exact bytes, instructions and PC-relative
literals are in [reader-checks.json](reader-checks.json).

| Body | Exact extent/hash | Direct non-stack reads | Direct non-stack writes |
| --- | --- | --- | --- |
|83ebd0|58B; f3cb47f144fb74e26009e5c54bc7d3d05acf6814317b74a5930b2c69d47a447d|u8 profile208598+1; conditionally u8+5|None|
|83f8bc|24B; 02fea25a46ff3557e0e7097d3e4ef73737716382c2fd350947964d2328ea1300|u8 profile208598+6; conditionally u16 accumulator20dbe4|Conditionally u16 accumulator20dbe4|

`83ebd0` moves inputR0 toR1. Input0 immediately returns0 without reading the
profile. Otherwise it subtracts the unsigned byte at `0x208599`, then compares
the wrapped32-bit result with0 using a signed condition. A nonpositive result
returns5. For a positive result it reads `0x20859d` and takes one of two paths:

- Nonzero byte: calls `0x83df6e`, sets R2=0/R3=`0x40040000`, then calls
  `0x83df84` and `0x83de78`, returning the latter's R0.
- Zero byte: calls `0x83df6e`, loads R2=`0x33333333`/R3=`0x40073333`, then joins
  the same `0x83df84` → `0x83de78` call sequence.

Those R2/R3 pairs decode as IEEE754 binary64 values2.5 and2.9. Their encoding
and float-shaped use do not independently prove the callees' ABI, arithmetic
operation, or absence of implicit global reads/writes. The first callee also
sees whatever volatile-register contents remain, including the profile address
inR2; no pointer-free or pure-call contract is fabricated from presumed types.
The three distinct local application callees remain explicit opaque boundaries.

`83f8bc` reads unsigned profile byte `0x20859e`. If it is<=4, the function
returns with inputR0 unchanged and no accumulator access. Otherwise it calls
`83ebd0` with the original inputR0, reads the accumulator using LDRH, adds that
old value to the returnedR0, writes the low16 bits using STRH, and returns the
full32-bit sum inR0. The other explicit writes in both functions are their
ordinary8-byte push/pop stack frames; R4/LR are saved/restored. No direct
peripheral, dispatch, mode, callback, or coefficient write appears.

Thus no direct dependency on the two changed coefficient bytes is present here.
The checked bodies instead depend on three profile bytes and the caller's input
and accumulator. Complete transitive read/write closure still requires an
already-qualified contract for the three retained arithmetic-shaped helpers;
this pass did not claim it. Whether any upstream caller uses `83f8bc`'s returned
R0 is also outside these two bodies. All unknown state/helpers remain preserved;
no deletion, coefficient change, retirement range or canonical update is approved.

Reproduce the static known-input extraction:

```sh
/usr/bin/python3.13 analysis/r11c-1304-stock/step-removal-review/calculation-retirement-review/independent-derived-reader/check_reader.py
```

It pins the whole original and both bodies, decodes every direct memory access
and call, resolves all literal addresses, validates the two constant encodings,
and rejects a changed original. It performs no native/emulated execution,
helper/ROM/device read or write, BLE/auth/lifecycle work, or canonical mutation.
`transitive_global_effects_proved=false`, `retirement_approved=false`,
`flash_ready=false`.
