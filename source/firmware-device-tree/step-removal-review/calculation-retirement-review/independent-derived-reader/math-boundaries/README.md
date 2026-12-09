# Three application math boundaries: global-read gap closed

The three callees of `83ebd0` are **local register/stack numeric implementations**,
not ROM veneers. Their complete reachable application code has no calls, no
out-of-image control transfer except normal returns, and no mutable/global or
peripheral memory access. They cannot observe coefficient bytes `20dbe1/e2` or
other excluded step state. This closes the prior direct-reader report's opaque
arithmetic-global-effect gap without removing or changing any helper.

| Entry | Entire reachable code | Instructions | Own stack maximum | Live numeric inputs | Caller-used result |
| --- | --- | ---: | ---: | --- | --- |
|83df6e|83df2c..83df7e,82B, including backward shared tail83df2c|41|0B|R0|R0/R1|
|83df84|83df84..83e1b2,558B|279|56B|R0/R1/R2/R3|R0/R1|
|83de78|83de78..83deda,98B|49|12B|R0/R1|R0|

Ranges are half-open. All369 instructions are decoded and saved in
[math-checks.json](math-checks.json), with exact source/range hashes, every CFG
edge, return, literal load, stack access and live-input-register set. A branch
from83df6e to83df2c is a local shared numeric tail and is included; no fourth
routine's call body was followed. All reviewed code lies in the pinned original
stock17 image, bias825fb0, SHA-256
`2d0f480efde36a17bdd1896020fff2a4f2b3105da72077b1d0b9664a29aaf1c2`.

The memory proof includes explicit operand checks, implicit push/pop handling,
rejection of unhandled multiple-register memory operations, and SP propagation
through every path/join. Ordinary stack loads/stores are inside each function's
allocated frame. Every return restores entrySP. Non-stack reads are exclusively
PC-relative loads from immutable numeric literal words in the original image;
none is dereferenced as a data address. There are no data accesses throughR0–R3
or other registers and no further callees. Thus absence of coefficient/global
reads comes from complete instructions and operand classes, not guessed names or
the2.5/2.9 constants at their caller.

Backward register liveness independently establishes the input sets above. In
particular,83df6e definesR2 before use and does not consume the profile address
remaining there at the caller. The double-shaped pair passed into83df84 and
returned to83de78 uses precisely the shown register values. Stack/callee-saved
work remains internal; the routines do not read caller stack arguments.

The register shapes and caller sequence correspond to the public Arm soft-float
interfaces `double __aeabi_i2d(int)`, `double __aeabi_dmul(double,double)` and
`int __aeabi_d2iz(double)`. The standard defines these conversions/multiplication
and their base-standard calling interface.
[Arm run-time ABI2025Q1, floating-point helper tables](https://github.com/ARM-software/abi-aa/blob/2025Q1/rtabi32/rtabi32.rst).
This is an interface correspondence, not an independent symbol-to-address map or
exhaustive IEEE rounding/exception correctness proof for these particular bytes.
Neither stronger claim is needed for the global-access closure.

Combined with the byte-pinned parent direct-reader proof, `83ebd0`'s source-data
dependencies are only inputR0 and profile bytes208599/20859d. Its caller83f8bc
also reads20859e and the16-bit accumulator20dbe4, and writes only that accumulator
itself. The full32-bit R0return remains an observable ABI output; downstream use
is the separate Android-worker task. No other state effect is hidden in these
three arithmetic boundaries. This result does not approve a retirement range or
assert the entire candidate preserves all consumers.

Reproduce this static proof:

```sh
/usr/bin/python3.13 analysis/r11c-1304-stock/step-removal-review/calculation-retirement-review/independent-derived-reader/math-boundaries/check_math.py
```

Checks pass for all three closed CFGs/369 instructions and one changed-original
refusal. No native/emulated routine, ROM body, peripheral/device, BLE/auth or
lifecycle execution/read followed; no stubs, canonical change, or helper removal.
`retirement_approved=false`, `flash_ready=false`.
