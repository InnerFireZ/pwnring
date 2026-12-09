# Isolated configuration-binding candidate

This combines the frozen numeric/step-menu a38 candidate with the tested revision core, scalar12 wrapper, two-owner wrappers, two fixed veneers, and the cold boot extension. It does not change canonical `prepare.py`, its selected object, any native image, or the three historical layout attempts.

Candidate: `configuration-bound-candidate.o`, SHA256 `ed4e21a171ab9baf7a447fa621988acf82740111c362fa638f24099eecd8b9c6`.

- Flash section content: 15,307 bytes (+512 versus a38).
- All 179 original functions plus 11 added functions remain: 190 total; all 27 required roots and both staging exports remain.
- Queue remains 600 bytes at `0x20e87c`.
- Real eight-byte NOBITS revision state is mapped at `0x20eb64..0x20eb6c`. Private arena use is 2,876 bytes, leaving 148 bytes. This is a real object definition, not an absolute-symbol or function substitute.
- Boot body is 48 bytes instead of 24. It is byte-for-byte the tested cold prototype body, with the same four relocation uses. The getter relocation intentionally resolves to the unchanged existing 60-byte getter instead of a duplicate local definition.
- Every original nonboot allocated section retains its bytes, flags, size and alignment; all 458 original nonboot allocated relocations remain exact. The combined object has 472 allocated relocations.

One fixed strict `--no-undefined` link was attempted in this new group. It fails solely on `runtime_placement_model` and `runtime_placement_submit`, and creates no executable. Its saved map places every present allocation within the prescribed regions without overlap; APPEND ends at `0x849fe8`, leaving 24 rounded bytes. This is a provisional present-section map. It excludes the two missing backend bodies and does not prove relocated executable fit, display ownership, native hook execution, or working firmware.

The prescribed crowded allocations are actual map sizes:

| Region | Present bytes / capacity |
|---|---:|
| `0x83eb24` owner wrappers + core boot init | 168 / 172 |
| `0x83f06c` write begin | 110 / 116 |
| `0x83e91c` boot wrapper | 48 / 48 |
| `0x83a860` commit + existing IRQ lock/unlock | 76 / 76 |
| STEP_X | 292 / 296 |
| STEP_Y | 380 / 380 |

`preservation-checks.json` validates all 23 existing fixed hook guards and 33 total symbolic patch records, including the reviewed 676+140+220 retirement prerequisites and the `0x83f832` omission. Scalar veneer `0x83a84c`, bulk veneer `0x83a854`, and proxy `0x83a85c` are fixed and checked. The defaults call remains a symbolic route at `0x8272b0`; boot uses the existing planner site `0x826708`. No patches have been applied and no serializer has run.

Verification reuses pinned, already-tested core/scalar/two-owner/cold inputs and adds exact body/relocation preservation, real-storage checks, map bounds, function/root retention, native byte guards, and conservative hook branch-reach checks. It does not rerun unchanged application/native suites or claim execution of combined boot/peripheral paths. Privileged maskable context, revision-writer coverage, and read validation being only point-in-time remain the original source contracts. Missing native model/submit activation remains explicit.

`check_integration.py` builds only before an attempt marker exists. `check_map.py` rechecks the saved map after the single attempt; it does not relink when the marker exists. `check_preservation.py` is read-only except its own receipt. The metadata-only correction from stale boot address `0x826748` to the existing planner's `0x826708` happened after the saved attempt; it did not change the object, layout script, map, or link count.

Production selection is false. `flash_ready=false`.
