# Isolated 16-byte, zero-stack scalar redirect option

PASS:32 actual original-versus-redirect pairs,64 native executions. Both
original setters unconditionally overwrite R1 in their first instruction:
`83ae10:f249` and `83ae1e:ef49` are literal LDRs intoR1. Neither reads incomingR1
or changes flags. This proves the dead-input prerequisite for these two entries
only. Their other inputs and all native return observables remain required.

The previous24-byte/all-entry-register plan and every file in its checkpoint
remain unchanged. This option is isolated and does not allocate the slot.

| Entry | Redirect | Veneer | Signed PC delta | Literal address |
| --- | --- | --- | ---: | --- |
| `83ae10` | `18e5` | `83a844` | -1488 | `83a848` |
| `83ae1e` | `15e5` | `83a84c` | -1494 | `83a850` |

Each8-byte veneer is `00490847` followed by an undefined Thumb-provider word:

```asm
ldr r1,[pc,#0]
bx  r1
.word UNBOUND_Thumb_provider
```

The code preserves R0, every other register except dead incomingR1, LR, SP and
flags, with **zero stack access**. R1 at the provider boundary is the provider
code pointer. The prospective single-R0-argument wrapper must ignore that R1;
before returning, it must restore native outgoingR1=`20dbc0` and preserve all
other native return observables:

- `83ae10`: full32 R0 unchanged; flags from `CMP R0,#0` using full32 input;
  original scalar behavior stores low8 at `20dbc0`.
- `83ae1e`: full32 R0 unchanged; incoming flags preserved; original scalar
  behavior stores low8 at `20dbcc`.

Both Thumb1 B16 branches are in range. Relocations are `R_ARM_THM_JUMP11` (102)
at the two entry branches and `R_ARM_ABS32` (2) at veneer offset4. Provider
symbols remain **undefined** in the standalone object. Future resolved words
must have Thumb bit0 set and point to separately qualified code.

```sh
/usr/bin/python3.13 analysis/r11c-1304-stock/scalar-entry-redirect-review/r1-scratch/check_redirect.py
```

The32 pairs vary incomingR1 across `0`, `20dbc0`, `ffffffff`, `200000`, use
full-width R0 edge values and four flag patterns. Provider-entry checks permit
only the declared R1 change. Actual original-return and redirected-return
registers, LR, SP, flags and config bytes match; finalR1 is exactly`20dbc0`.
Stack/caller canaries remain untouched and only the original config byte is
written. Targets are temporary fixture copies of original setter bodies,
not production revision/mutation wrappers or success providers.

The16 bytes at `83a844..83a854` are **not available now**: the104-byte name
helper still occupies CALLBACK_F. Relocation of that helper, preserving prior
callback disable entries/source guards, actual wrapper implementation and
return-ABI qualification, final link/mapping and release gates remain separate.
There is no provider binding, helper relocation, allocation, packing/runtime
edit, firmware image or device action. `flash_ready=false`.
