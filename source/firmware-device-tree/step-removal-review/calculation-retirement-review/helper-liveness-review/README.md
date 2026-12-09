# Three existing helpers:0 additional reclaim bytes

All three helpers retain callers after the exact676-byte calculation retirement
and conditional140-byte emitter/weighted-leaf retirement. **Each qualifies0
additional bytes.** No range, pool or entry from these helpers is proposed for
overwrite, and the complete48B EWMA prefix stays intact.

| Helper | Retained incoming witness | Why retirement does not remove it |
| --- | --- | --- |
|83eb20|Actual BL83f832→83eb20|Retained driver call lies outside both676 ranges, the48B/20B replacement prefixes and conditional140 ranges|
|83e918|Actual BL83eb80 and83eba2→83e918|Both occur in retained83eb20|
|83f594|Actual BL8330c6→83f594; also83e91a/83eb38|Independent external call and both retained helper calls remain outside retirement|

Emitter calls83f0a4 and83f0d2 also target83eb20. Those two sources lie inside the
conditionally retired emitter interior, but removing them does **not** remove
the83f832 driver call. Therefore dead propagation cannot mark83eb20 dead, cannot
mark its83e918 callee dead, and cannot remove83f594. The original getter's known
EWMA-word dependency is preserved, not replaced by a constant or inferred from
sample nonexecution. No new execution suite ran.

The bounded whole-image scan covers direct branch encodings, PC-relative loads,
ADRs and32-bit words at **every byte alignment** into exactly three code/pool
spans:83eb20..83ebd0,83e918..83e94c and83f594..83f5a4. These are analyzed extents,
not reclaim grants. There are no fixed address words or ADRs into them. Literal
loads into their pools are only from their own corresponding helpers:

- `83eb20` loads83ebbc/c0/c4/c8/cc.
- `83e918` loads83e940/44/48.
- `83f594` loads83f5a0.

Two apparent conditional branches are recorded as literal-word encodings:
83eb1c contains20dd44 and is PC-loaded at83ea88;83ebc4 contains20dbdc and is
PC-loaded at83eb28. The latter belongs to the83eb20 pool. Their raw branch-shaped
encodings and consumers remain in the receipt; the0B decision does not require
discarding an uncertain incoming edge. Arbitrary computed ingress is not claimed
globally disproved.

The exact approved replacement byte strings are scanned separately at their
original addresses and add no references to these helpers. Source expected
bytes, all676/conditional140 range hashes, neighbor/entry guards and the48B
EWMA-prefix size are checked against the original stock17 SHA-256
`2d0f480efde36a17bdd1896020fff2a4f2b3105da72077b1d0b9664a29aaf1c2`.
The original file is unchanged; no patched image or executable overlay is built.

Reproduce:

```sh
/usr/bin/python3.13 analysis/r11c-1304-stock/step-removal-review/calculation-retirement-review/helper-liveness-review/check_references.py
```

[checks.json](checks.json) contains exact source/contract hashes, all observed
references, replacement checks, retained witnesses and0-byte decisions. It uses
no sample-nonexecution argument and does not rerun9800 frames. No additional
function/context, native auth/BLE, ROM, device, packing, patch, canonical edit,
RAM reclaim or676-contract change. All195 canonical pins match. Stop after these
three helpers; `qualified_reclaim_bytes=0`, `flash_ready=false`.
