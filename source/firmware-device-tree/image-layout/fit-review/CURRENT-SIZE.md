# Current e72c size pass

This pass uses only selected object
`e72c424576a4b4de2f0199e140cfe3eb4757d2a7f2ff7d538bde2caaa7ea3293`:
target hot layout, name provider,28 source units,16 production roots and three
unresolved ports. The ordinary rebuild reproduces that SHA256 exactly. Older
five-port LTO numbers are not used.

Every comparison retains both staging exports `pwnring_stage_level` and
`pwnring_stage_resolve`, as well as all16 production roots. The three unresolved
symbols stay exactly `runtime_notify`, `runtime_ticks`, `sec_port_apply_pairable`.
Queue storage remains600 bytes, and ARMv6-M/Thumb-1 instruction audits pass.

| Isolated build | Raw flash | Alignment-sorted placed span |
| --- | ---: | ---: |
|Selected -Oz, no LTO|12183|12183|
|Full LTO, staging exports retained|12091|12091|
|Full LTO plus inline-threshold0|12183|12183|
|Shared byte-clear reuse, no LTO|12155|12155|
|Shared byte-clear reuse plus full LTO|12063|12063|

Full LTO saves92 bytes on this snapshot. The previous inline-threshold tweak has
no benefit here. A single concrete source-sharing experiment saves another28
bytes, with or without LTO:

- Add the generic-alignment `__aeabi_memclr` alias to the already byte-wise,
  volatile `__aeabi_memclr4` implementation.
- Reuse it for the unchanged-size runtime-state, keyboard-state and31-byte
  advertising-buffer clears. No guard, layout, capacity or validation is removed.

The four-file proposed diff is `current-e72c/shared-zero/experiment.diff`; only
isolated copies were changed. The generic byte-clear alias passes8436 bounds and
alignment comparisons under ASan/UBSan. The full compiled components preserve
all roots/staging exports, RAM accounting and unresolved symbols. Full runtime,
native-ABI and boot regressions remain required before production edits/selection.

Best experimental component: `current-e72c/shared-zero/full-lto/component.o`,
SHA256 `36939307ec2905ad3350cb6b28f84c1211eeba012534a803b12af99a051b2de6`.
Its12063 bytes are still235 over the nominal11828-byte window, or236 after
four-byte rounding, before the three pending providers. There is no fit claim.

Reproduce with `check_current_lto.py`, then `check_shared_zero.py`. Exact frozen
sources, headers, flags, commands, roots, object hashes and audits are in
`current-e72c/current-lto-checks.json`, `current-e72c/commands.json` and
`current-e72c/shared-zero/zero-checks.json`. Final diagnostic ELFs use placeholders
for unresolved ports; no firmware image or production source was changed.
