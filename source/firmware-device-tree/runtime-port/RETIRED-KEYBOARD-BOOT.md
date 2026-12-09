# Custom keyboard after legacy HID retirement

`integrated_boot_check.check_retired_keyboard_boot` extends the existing FINAL
boot checks with the real custom runtime/keyboard initialization. Ten cases pass
on candidate8d7c3ea8…927920. The receipt is
`input-provider-integration/retired-keyboard-boot-checks.json`.

The same10 cases also pass on the actual strictly packed executable
5c7dc7ff819098e4233781e1402c2c7791ae49cf15d3e398efd9228736145bc5.
`input-provider-integration/packed-keyboard-boot-checks.json` pins that ELF and its
diagnostic baseline. Actual runtime reads in reclaimed legacy storage execute
under the ownership checks below; the original retained-service record hash is
c44ccbd4cf85054a61c9d448c60d15be857bea403a2be98bdcf28c4eadb3c430.

This reuses the pinned cold-initialization fixture and captured public/native
server registration path from `legacy-hid-retirement/check_cold_init.py`.
It executes the compiled cold RAM wrapper, original data/overlay initialization,
compiled service wrapper, original retained service wrappers, actual private
allocation/anchor, actual qring/keyboard constructors and native table append.
The registration's308-byte attributes are constructed from the real77-byte
keyboard schema and checked byte-for-byte. The native record retains their
persistent private-RAM address and the final ELF's real read/write/CCCD function
addresses. No temporary synthetic keyboard descriptor replaces that path.

For two dirty fills and both explicitly modeled optional-built-in modes, paired
diagnostic runs prove actual dynamic keyboard ID5 before retirement and4 after.
The four retained native records and IDs remain identical, general callback
2077ac remains82d065, legacy ID209beb is255, and legacy subscription/callback
storage remains cold-zero. Four ordinary registration rejection cases correctly
produce custom ID3. Two missing-expanded-zero cases refuse private registration.
Repeated private registration neither appends nor changes retained state/table.
Native initializer return, saved registers, stack and redzones are preserved.
No pre-scheduler uptime read occurs.

For the actual packed executable, runtime allocations may occupy the retired
table bytes. The fixture permits only verified runtime-owned reads/execution in
that span and still rejects old native table ingress. It does not run an enabled
legacy service against overwritten tables. Instead it compares the four retained
record hashes to the pinned preceding diagnostic baseline; the report identifies
that reference. Each packed check records the actual executable SHA separately
from its component object SHA.

Reproduce the diagnostic baseline:

```
/usr/bin/python3.13 analysis/r11c-1304-stock/runtime-port/retired_keyboard_boot_check.py
```

Then add `--final-elf /absolute/path/to/the/final.elf` to check actual placement.
Use `--object` when testing another component, and first create its matching
diagnostic baseline. Diagnostics are auto-cleaned from `/tmp`; only receipts are
saved beside the supplied component.

Explicit substitutions remain ROM copies/clear/compare/log, table allocation,
the server-init readiness boundary, optional-built-in initializer body, existing
opaque stock feature/auxiliary/final helper bodies, cached configuration setter
status results and attribute-count arithmetic. Four failure cases substitute a
rejected ordinary registration. These are test dependencies, not production
success stubs or proof of hardware readiness. Native ready-for-activation stays0;
no asynchronous controller activation or completion is synthesized. No connection,
authentication, lifecycle, device or radio execution occurs.

This closes custom keyboard cold-registration integration under those models.
Whole-chip boot, actual controller activation and physical behavior remain
unverified. Production selection, fit and image approval remain separate gates.
`flash_ready=false`.
