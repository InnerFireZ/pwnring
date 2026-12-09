# Current23-site offline packing checkpoint

Exact source object64e090b50153fba75b661223cd2564c185d3a25eb7fe5c37b653edeb8898c02b
strictly links to ELFbf578f45e90fce963f844ae8344f2b306554ade8eb62bfd4b23457d956d744db.
The stable offline ELF is `offline-candidates/menu-heart-64e090b5.elf`, retained
under root authorization for runtime's packed-boot/default-prepare checks. It is
not an Android asset, approved release or OTA package.

All173 flash input sections/13419 raw bytes,133 global function exports,27 roots
and both staging exports survive. No unresolved substitution, extra GC, ICF,
source cut or alignment relaxation is used. The four fixed ranges remain1888B;
1884B are occupied. Actual append span11536B ends849edc, leaving **292B actual
headroom**. Queue600@20e87c and private RAM contracts are unchanged.

The additional approved sites are:

| Native address | Exact original bytes | Replacement target/change |
| --- | --- | --- |
| 83b224 | 401cc0b2 | BL pwn_stock17_menu_next |
| 83b24e | 68790028 | BL pwn_stock17_menu_restore |
| 83b2a6 | 0321 | 0121, cold menu default1 |
| 82b400 | fdf765fc | BL pwn_stock17_heart_request_gate |

The planner has23 records/15 BLs, preserving all five button hooks and legacy
HID/trajectory disables. The native-byte checker explicitly verifies the two
original non-BL menu pairs: increment+UXTB and LDRB+CMP0. Hook destinations remain
actual Thumb function instruction entries in qualified ELF code. The heart site's
old BL is independently decoded as828cce. The menu defaults/hooks and heart hook
are mandatory to assembly; omissions/wrong forms fail closed.

Frozen menu source26B skips page3 by mapping the incremented or restored3 to5;
the original caller retains its other normalization behavior. Restore preserves
R5 and returns CMP0 flags for the following native branch. Cold default is1.
Frozen heart source32B returns the native refusal predicate for start
subcommands1/6 of the already-qualified69 handler and forwards other cases to the
unchanged charging predicate. This does not claim that all native/background
heart behavior stops. No additional pulse code/data is reclaimed.

## Validation and history

The seven current/historical packing suites pass. The new batch suite has31
negative cases, including CRC-resealed corruption at all four new sites and
missing mandatory planner records. Existing typed immutable data, original-byte
pins, ELF/Thumb entry, bounds/RAM/CRC/sum and exact-original diff checks remain.
The real147244-byte package verifies entirely in memory; no OTA file is written.
Four temporary serializer fixtures/33 corruptions and the historical synthetic
prototype also pass; the prototype retains22 own rejects plus four redirected
original suites and still forbids caller-selected production reclaim.

`check_link_current.py` now pins its incomplete-input negative to historicaldec9,
so promoting the fully bound preferred object cannot cause a false negative test
failure. Missing symbols remain genuine link errors. Relocatable input rejection
still applies regardless of unresolved count.

The 8d7c/19-site source/evidence snapshot is preserved in `history/8d7c-19-site/`.
Only metadata/validator root-path depth is adapted in that runtime snapshot;
`snapshot.json` records original and snapshot hashes. Historical
`check_legacy_hid_packing.py` and `check_trajectory_packing.py` verify/import that
frozen pipeline and remain runnable; they cannot silently use the new23-site
planner. The old exact ELF/map/headroom348B remains a distinct checkpoint.

Reproduce the current batch with `/usr/bin/python3.13 check_menu_heart_packing.py`.
`menu-heart-candidate-placement.json/.map`, `menu-heart-packing-checks.json` and
`menu-heart-packing-freeze.json` contain exact inputs, output hash and measured
allocation. Reproduction atomically replaces only the owned offline ELF snapshot
after complete validation. It does not select a production release.

Component owner reports all existing FINAL suites,1044 native menu cases and
517 native/1025 sanitized heart cases on this exact source object. The independent
packed-boot and assembled-address follow-up workers must separately pin the new
ELF. Their results are not inferred from the earlier5c7d/19-site ELF.

Notify source publication and pairability completion remain uninstalled; hardware
behavior/whole-chip boot and release activation remain gates. No device, flash,
asset or install-approval change occurred. `flash_ready=false`.
