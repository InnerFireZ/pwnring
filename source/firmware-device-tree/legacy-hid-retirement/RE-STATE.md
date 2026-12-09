# Original HID service retirement:1068B offline range contract

The original mouse/digitizer/consumer HID service can be retired as a closed
unit for **offline packing tests**, preserving the new custom keyboard service.
The proposed range is1068 contiguous bytes at845a00..845e2c (end exclusive).
It requires a four-byte invalid-service return stub at original registration
entry83a964. Root approval/integration is separate; no production patch or image
is made by this directory.

`retirement-contract.json` SHA256:
`f1da2f8127b665902f46bb454106317a9abf2ae3d9c8fbf83a8e217d0a9c2f27`.
Original current R11C_1304 stock17 SHA256:
`2d0f480efde36a17bdd1896020fff2a4f2b3105da72077b1d0b9664a29aaf1c2`.
File offset=VA minus825fb0. No stock12 or old-ring offsets were substituted.

## Exact bytes and required disable

| Part | Address range, end exclusive | Bytes |
| --- | --- | ---: |
| Two original ReportMaps | 845a00..845b36 | 310 |
| Zero alignment gap | 845b36..845b38 | 2 |
| Original27 attributes, stride28 | 845b38..845e2c | 756 |

Combined range SHA256:
`6be65d25a8adce00abaf39678d3b96f03030603e1c2ca211459db918f448fc5d`.
Start/end are four-byte aligned; raw and initial alignment capacity are1068B.
Final function/section placement remains the packager's responsibility.

Required registration-entry patch:

- Address83a964, expected `3eb51549` (PUSH then LDR), replacement `ff207047`
  (MOVS R0,#255;BX LR). Preserve the remaining function body.
- Keep original caller82d822 and ID store82d826. The latter stores255 at209beb.
  Native registration already uses255 for failure; a plain BX LR would return
  the low byte65 of the application callback argument and would be unsafe.
- No new caller redirection is required. All normal entry calls, including a
  later repeat, return an invalid ID without registering the retired table or
  installing its application callback. SP and callee-saved registers survive.

Preserve neighbors: Battery Service callbacks8459f4..845a00; original HID callback
table845e2c..845e38; previous function return83a960..83a964; code83a968..83a970;
literal pool83a9a8..83a9c8; and stock initializer bytes82d820..82d82a. The contract
pins these guards. All other bytes stay unchanged except separately reviewed
existing package patches and the independently approved820B trajectory contract.

## Observed map/table/callback closure

The complete aligned address-word scan finds only three pointers into the range:

| Pointer word | Value | Actual consumers |
| --- | --- | --- |
| 83a9b0 | 845a00 | read callback83a7fe/83a806 selects the two maps |
| 83a9bc | 845e00 | registration83a966/83a970 uses this as base for callback words beyond the range |
| 83a9c4 | 845b38 | registration83a978 supplies the attribute table |

Original registration83a97e passes the table and callbacks to shared GATT83c008.
The retained-entry stub prevents that call. The callback table remains intact:
845e2c→83a7a1/read,845e30→83a843/write,845e34→83a8ad/CCCD. Those words are the only
observed entry pointers; no independent direct caller or ADR reaches these
callbacks. The only observed registration entry call is82d822. No alternate
normal table-registration/read-callback exposure remains in the observed graph.

Write callback branches83a874/83a8aa share the read callback's epilogue83a828;
they do not enter ReportMap selection. Both callbacks belong to the same
unregistered unit and all callback code remains untouched. Three apparent write
callback branches are second halfwords of actual BL instructions at83a8c8,
83a94a and83a994; the remaining apparent CCCD branch at83a9a8 is its state-pointer
literal20db98. The adjacent generic sender83a934 is retained; no normal direct
call or pointer to its entry was found. Shared GATT83c0d2 is never reclaimed.

Seven raw ADR-like matches are data: four are low halfwords of preserved adjacent
GATT callback pointers (custom serviceA00A and Battery Service180F); three lie
inside the independently decoded original ReportMaps. Four raw branch-like
matches lie in preserved lookup arrays read by indexed LDRB users at8414c8 and
84394e. They are not executable ingress. The exact scan outputs and classifications
are asserted by `check_retirement_contract.py`.

No concrete unresolved ingress remains. Arbitrary computed interior references
are not globally disproved; none was observed. This is the bounded static limit,
not a claim about every possible runtime control flow.

## Independent cold-init and shifted-ID witness

The separate worker owns `check_cold_init.py` and [COLD-INIT.md](COLD-INIT.md).
Its frozen `cold-init-checks.json` SHA256 is
`160c8f29989af83037b7371d98dca0d7d147f06bb9954f6b8f179a2d3da82dd8`.
Twelve native cold-initialization comparisons,60 old-sender refusals and3 original
source-corruption rejections pass, with the retired data poisoned in emulator
memory and only the four-byte registration-entry disable applied there.

The original cold data/BSS/overlay initialization, stock service initializer,
four retained registration wrappers, captured public server init/registration
and old sender gates execute. Allocator/platform-readiness/optional built-ins,
opaque auxiliary profile/final helpers and documented arithmetic boundaries are
explicit fixture substitutions. Results cover two dirty-memory fills, capacities5/6,
built-in modes0/1 and retained-registration failure cases; original nonlegacy
IDs/order/app globals and ABI/SP/redzones are preserved.

Legacy ID209beb becomes255, while old subscription flags20db9a/20db9b stay
cold-zero. All five old senders stop before native send. A separately compiled
retained registration port assigns the custom table dynamic ID4 instead of old
appended ID5; the unchanged production adapter stores the returned ID through
`runtime_server_register(&s->service,...)` and uses `s->service` when sending.
It does not hardcode ID4 or5. Native GATT bounds also reject the invalid legacy
ID255. The custom308B attributes in this witness are synthetic registration data;
the whole custom keyboard runtime/boot was not executed by this retirement test.

## Scope, integration and limits

This removes the original HID mouse/digitizer/consumer service. Keep UART,
updater, display, physical button/hold, charging/Battery Service and the new
keyboard service/owner/CCCD/neutral-read/queued-release guards. Existing stock
service initialization runs first; the custom registration wrapper still follows
it. Existing capacity6 can remain; this contract changes no heap/slot capacity.
Only cold firmware boot is qualified, not a hotpatch of active GATT records.

Run `/usr/bin/python3.13 check_retirement_contract.py`. It checks exact boundaries/
failure ABI/neighbors, observed references/callback closure, and hashes/postconditions
of the independent cold witness without rerunning that suite. Reproduction of
the native witness is documented by its owning worker.

Root must review this additional range and entry patch before any packaging
integration. The existing820B contract is unchanged. Full preferred-object/custom
keyboard regressions, final linked placement/diff validation and real host GATT
cache/reconnect behavior remain separate. No device/ROM/authentication/lifecycle
work, production image, flash approval or payload execution occurred.
`flash_ready=false`.
