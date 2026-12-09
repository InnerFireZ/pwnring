# Historical synthetic proof and current fixed production contract

Root subsequently approved the exact three trajectory ranges in contract
`d200fdb0741bcfa47594afbfd375c9162b88c9563e25c1bb02086da8dcf8d2aa`
for offline packing, with two mandatory retained BX LR entry stubs. The production
helpers now implement only that fixed whitelist; see `check_trajectory_packing.py`
and `trajectory-packing-checks.json` in the parent directory for current proof.
No caller-selected production range or installation approval is enabled.

The synthetic prototype below remains runnable after that integration. It now
supplies isolated fixture metadata and range predicates to copies of the current
helpers, rather than applying obsolete append-only source-replacement patterns.
Its empty-range append-only mode is fixture-only. Its22 rejection cases and the
four original packaging suites still pass. The original proposal below records
the earlier proof context; its unqualified272B lead is not the approved contract.

# Original fixture-only exact-range reclaim proposal

At the original proposal checkpoint no production range was qualified or enabled.
The272-byte lead was conditional and was not used. The prototype itself never
edits production packaging files and retains its append-only fixture default. This is a small executable proof of the
packaging changes needed after an actual range is separately qualified.

## Minimal proposed changes

1. A reviewed range needs its exact original start/end and complete before-bytes,
   under the same full stock SHA pin. Reject misalignment, overlapping ranges,
   headers, existing hook/dataword sites and version/metadata fields. An ELF
   section or load segment must fit one whole allowed range; adjacent declarations
   do not silently authorize the gap between them.
2. The linker would explicitly place selected sections in named reclaim regions
   and separate read-only load segments. Ordinary sections remain in APPEND and
   keep the same84a000 ceiling. This proof uses an isolated temporary linker
   script; `current-ring.ld` stays unchanged.
3. Validator section/load predicates may accept append OR one approved range.
   All other ELF32/ARM/ET_EXEC, zero-undefined, CPU/Thumb mapping/instruction,
   private-RAM, queue, alignment, overlap and segment checks remain unchanged.
4. Hook targets may use those same flash ranges while retaining the existing
   named-function, Thumb bit, function size and decoded instruction-entry checks.
   Literal data and the middle of a wide instruction remain invalid destinations.
5. Assembly may overwrite only the actual allocated section bytes inside a pinned
   range. Its allowed original-byte diff adds those exact written bytes, rather
   than the entire reclaim interval. Unused bytes inside the interval remain
   original. Existing reviewed hooks, metadata/CRC updates and append padding keep
   their existing rules. Exact reconstruction still rejects unsupported changes
   even when the caller recalculates valid checksums.

No extra optimizer, stub, original flash-ceiling change or approval rule is part
of this proof.

## Runnable regression

```
/usr/bin/python3.13 analysis/r11c-1304-stock/image-layout/reclaim-support/check_reclaim_support.py
```

`prototype.py` uses isolated in-memory copies of the current trusted packaging
helpers with exact source-pattern guards. Only the range predicates and reclaimed
section copy/diff handling are extended. This keeps the complete existing checks
in the proof without editing shared production files or duplicating their parser.
Those guarded substitutions are test scaffolding, not a production implementation.

The temporary stock fixture copies the pinned original, then manufactures64bytes
of NOPs at828800 and pins the resulting **different synthetic SHA**. This address
is solely a synthetic fixture location, not a real code-reclaim finding. Its
expected bytes are explicitly supplied. A temporary linked service wrapper uses
four of those bytes plus ordinary appended code; its changed BL destination is
independently decoded. The remaining60pinned bytes stay unchanged.

Empty ranges retain append-only behavior. A real production stock SHA combined
with any reclaim range is explicitly refused by the prototype, even with matching
original bytes. No production allowlist is created.

The regression passes22 focused rejection cases: default/production refusal,
wrong full/range pins, range overlap/alignment/protected sites, unapproved original
sections/overflow, literal and mid-instruction targets, unsupported instructions,
non-Thumb entry, undefined symbols, rechecksummed changes elsewhere/in unused
pinned bytes/in reclaimed code/in append space, and stock mutation after policy
creation. It also runs the original linker, ELF validator, patch planner and
four-fixture assembly suites, redirecting their receipts into a temporary folder.

`checks.json` records results and before/after hashes proving production sources
and the real original stayed unchanged. Temporary stock/ELF/package files and
receipts are removed. No production image is written or approved, and complete
activation remains false.

`additional_qualified_production_ranges=[]`;
`caller_selected_production_reclaim_enabled=false`;
`flash_ready=false`.
