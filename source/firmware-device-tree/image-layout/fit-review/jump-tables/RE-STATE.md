# Single compiler-flag comparison: allow jump tables

Removing `-fno-jump-tables` **increases flash by8 bytes**. Retain the production
flag. No size optimization or new provider is proposed by this experiment.

The exact selected object `dec9b89ba59d6283541c2167377a7af7b9de93c33d7cd76a40f22185672435a2`
was frozen with its receipt, prepare.py,29 source units and all compiler-reported
local/SDK headers. The baseline rebuild reproduces that exact object SHA256.
Only the single requested flag differs between the two variants: M0+/Thumb1,
soft-float, `-Oz`, hot layout, OS milliseconds and all source guards are retained.

| Measurement | Baseline | Jump tables allowed |
| --- | ---: | ---: |
| Allocated flash sections | 12119 | 12127 |
| Same alignment-sorted diagnostic placement | 12119 | 12127 |
| Instruction bytes in executable sections | 11400 | 11398 |
| Mapped data bytes in executable sections | 452 | 462 |
| Queue RAM bytes | 600 | 600 |

All17 production roots and both staging exports remain present with Thumb entry
addresses. The complete defined function set is unchanged. Two functions grow
by4 bytes each (`orbit_hid_led`, `sec_hal_pair_reply`); no behavior of these
functions was investigated. Undefined symbols remain exactly `runtime_notify`
and `sec_port_apply_pairable`. No compiler helper appears, and no implementation
or guessed address was added.

Both partial objects pass the existing ARMv6S-M/Thumb1 attributes and complete
`$t` opcode audit. `$d` ranges are excluded from instruction decoding and recorded
in `mapping-audit.json`; they account for the additional embedded table/data
bytes. Actual diagnostic queue placement remains `20e87c`,600 bytes/alignment4.
No writable allocated section is added. The fixed private arena/state layout and
source capacities are unchanged.

Reproduce with `/usr/bin/python3.13 check_jump_tables.py`, followed by
`/usr/bin/python3.13 audit_mapping.py`, from this directory. `commands.json`
contains the exact compilation and link argv; `jump-table-checks.json` contains
source hashes, complete root symbols, audits and sizes. `source/` is the frozen
input tree. Placement uses only diagnostic sentinels for the two existing
unresolved ports, so neither placed ELF is a runnable firmware candidate.

Only this one flag comparison ran. Full behavior regressions were not repeated;
the production selection/source files were untouched. No device/ROM operations,
activation, firmware image or payload execution occurred. `flash_ready=false`.
