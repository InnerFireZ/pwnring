# Target-only RAM field placement

PWNRING_R11C_HOT_LAYOUT moves the executor's1576-byte profile after its24-byte
control state and puts runtime flags/timing/security before the large keyboard
attribute and HID buffers. Cortex-M0 short load/store offsets can then reach hot
fields with fewer address-building instructions. No guard, field, operation,
profile capacity, packet format or persisted format is removed/changed. The
portable default remains unchanged when this target selection is absent.

`hot-layout/measure.py` reproduces exact baseline0aef8ec1… from frozen28 input
objects before comparing. Core-only movement saved198bytes; adding runtime field
placement saved384 total:12567→12183 raw flash bytes, still355 over11828 before
three missing bodies/alignment. Both use normal-Oz and the same16 roots,3 missing
ports,600-byte queue and all Thumb1/ABI guards. The experiment has commands, source
and object hashes and independent instruction/section audit. No LTO is selected.

The production selection requires the same three runtime host variants under
ASan/UBSan in BOTH default and target layouts, plus the other baseline sanitizer
suites and every FINAL compiled native/boot/CRC/queue/name/transport/security proof.
State stays2108, private prefix/state2124, queue600 at20e87c; target profile offset24
and executor size1600 have explicit compiler assertions. Anchor/state placement
and overall reserved arena do not move. The wire profile remains byte-exact and
the portable CRC oracle is linked separately for the FINAL comparison.

See release-status.json for the selected object and completed regressions, not the
standalone experiment's pre-regression status. Hardware behavior/stack bounds and
the three unresolved contracts remain separate. `flash_ready=false`.
