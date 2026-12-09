# CURRENT — trajectory unit approved for offline packing integration

Root approved the bounded820B trajectory unit for OFFLINE packaging integration
after independently checking the dispatcher. This is not image/install approval.
See `TRAJECTORY-UNIT.md` and `trajectory-reclaim-contract.json`, SHA256
`d200fdb0741bcfa47594afbfd375c9162b88c9563e25c1bb02086da8dcf8d2aa`.

Exact overwrite ranges (end exclusive):83864a..8386be/116B,
8386c0..838754/148B,845454..845680/556B. Retain838648/8386be as BX LR entries
with required original-byte checks70b5/10b5 and replacement7047. Contract includes
neighbor guards; all other stock bytes remain unchanged except independently
reviewed package patches. At4-byte range-start alignment, capacity is818B before
further placement costs. No production edits by this worker.

Static `check_trajectory_unit.py` PASSES: five function boundaries/explicit data
mappings, observed incoming references, eight exact table extents, ignored return
value, unchanged adjacent code/literals and original cold-zero BSS. No concrete
unresolved ingress was found; arbitrary computed interior pointers are not globally
disproved. Directional trajectories are disabled; tap/media functions remain.

Root-owned `check_disabled_dispatch.py` independently PASSED28 native selector
comparisons across two report modes plus2 retained-entry cases. Reclaimed interiors
were poisoned; actual native switch helper executed. Other action calls, saved
registers and SP were preserved; disabled paths did not schedule trajectories or
enter reclaimed interiors. Controlled selector getters, recorded external actions/
timer creation and cold-zero RAM are explicit fixture substitutions. Receipt:
`disabled-dispatch-checks.json`, SHA256
`2c1f64835130b05300ee7ebbcd922658c879c8eb1b2f095aa93d0cdd9df3a736`;
checker SHAbdd9eaf94898d2da33a5395973533fb188e556fb6f0ba7680260d82dec278aae.

android_setup_ui owns exact production packing integration after root approval;
this worker's contract is stable. Full-image integration, physical behavior and
live hotpatching remain unqualified. No device/flash action occurred.
`flash_ready=false`.

Latest bounded fallback chunk: `check_remaining_dispatch.py` PASS. Removing the
remaining3 dispatchers plus5 helpers could yield584 extra raw bytes with retained
entries (576 at4-byte range-start alignment), but **0 additional bytes qualified**.
Specific gap: cause0D producer83373e..83378e and the first two callback-like
dispatchers have no established gesture-exclusive normal feature origin. Remaining
dispatchers also call82c7c2/829ea4/8347b6/82c8c2; blanket stubs remove those preserved
actions. Shared physical event queue838aca/838a58 must stay. See
`FALLBACK-HEADROOM.md` and `remaining-dispatch-checks.json`. Existing820B contract
and all production files stayed unchanged; no further entrypoint traced.

---

# Historical first helper-only pass

**Safe reclaim currently0 bytes.** Five current-stock17 report helpers occupy
`829cec..829dec` (256B); their shared literal pool `829dec..829dfc` adds16B.
All272B are conditional candidates. Twelve incoming direct BL encodings remain;
their callers have not been proved gesture-exclusive. Disabling one ingress or
feature does not make these bytes safe to overwrite.

Original current R11C_1304 stock17 SHA256:
`2d0f480efde36a17bdd1896020fff2a4f2b3105da72077b1d0b9664a29aaf1c2`.
File offset=VA minus825fb0. Starting anchors: current
`runtime-port/STOCK17-BINDINGS.md` and qualified native GATT sender83c0d2;
roles agree with the separate current `hid-reuse-review/` map extraction.
No old-ring offsets/maps were used. No blocked authentication/lifecycle work
or broad footprint analysis was resumed.

| Helper, end exclusive | Bytes | Role | Direct BL encodings |
| --- | ---: | --- | --- |
| 829cec..829d22 | 54 | mouse6 | 8385d0,838684 |
| 829d22..829d4c | 42 | mouse neutral6 | 8385d4 |
| 829d4c..829d9a | 78 | digitizer8 | 8385e4,8385ee,83869c |
| 829d9a..829dc4 | 42 | consumer3 | 8385aa,83862e,8387a8 |
| 829dc4..829dec | 40 | consumer neutral3 | 8385ae,838632,8387ac |

Each function calls shared native GATT send83c0d2. Retain that transport,
subscription flags20db9a/20db9b, current connection at209bcc+12hex and stock HID
service ID209beb. These shared dependencies are not gesture-only free space.
Stock ReportMap/GATT table/active callback registration are excluded from the
272B proposal. This pass examined five candidate bodies, without tracing the
upstream gesture engines or additional dependency bodies.

The halfword scan found no absolute entry-pointer candidates and found PC loads
of the16B pool only inside these bodies. It does not prove absence of computed
pointers, indirect callers, interior branches or all runtime ingress. No caller
has been removed, changed or proved unreachable.

Even all272B would leave19B of dec9's291B raw overflow before two missing port
bodies; final placement/alignment may add costs. The existing linker admits
payload only at8471cc..84a000. Root independently confirmed the ELF validator,
assembler and patch-target mapping also enforce append-only allocation. Cave
reuse needs explicit qualified ranges in all stages and reviewed caller changes;
a linker placement change alone is insufficient. No range is proposed for use.

Three discriminating checks: exact pin/five body boundaries+sends; direct BL/
pointer/literal scan; existing append-only linker constraints. Run
`/usr/bin/python3.13 check_reclaim.py` here. `reclaim-checks.json` records exact
hashes/ranges/unknowns; `five-helpers.txt` contains instructions.

No production edits, patch/image generation, device/ROM calls, report/payload
execution or hardware tests occurred. `flash_ready=false`.
