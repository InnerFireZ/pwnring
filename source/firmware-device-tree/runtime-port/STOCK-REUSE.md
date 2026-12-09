# Reuse stock17 code without removing runtime checks

The stock17 source already contains unsigned32 division at83d57e. It returns the
quotient inR0 and remainder inR1, preserves callee-saved registers/SP, and is called
by the original firmware at83b482. `stock17_division.c` reuses that exact pinned
body for nonzero denominators instead of retaining another software divide loop.
The portable94-byte division implementation remains in baseline/review components;
only the selected production link replaces its object, exactly once.

The original native divide-by-zero path returns a different result. The new
adapter explicitly retains our existing zero contract: UINT32_MAX quotient and
the original numerator as remainder. A direct alias to native division would
break that contract and is not used.

`division_check.py` runs2532 boundary/seeded random cases for each EABI entrypoint,
both standalone and on the final production object. In the stock-selected checks,
the actual native Thumb body executes without any ROM/peripheral substitution for
5020 nonzero cases;44 zero cases remain in the adapter and cannot enter native
division. RegistersR0/R1, SP and all callee-saved registers are checked. No safety,
clock-frequency, ownership, NoDisplay or fresh-origin check was removed. Compiler
flags remain normal-Oz; no rejected LTO/inlining/outlining experiment is repeated.

Exact current source/object hashes, byte counts and test results are recorded in
release-status.json; check_fit_accounting.py independently places the current
object for accounting. This is source reuse for the pinned stock17 candidate, not
a current-stock12 hook, full image, or physical validation.

## Native profile CRC without changing the default implementation

The selected stock17 core uses seeded CRC body82e4d2 and its256-entry table8450e8.
Every table entry matches the existing CRC16/A001 recurrence. The target header
invokes that body for header bytes0..37 and payload bytes40..end, excluding the
stored CRC bytes38/39 exactly as before. The shared core's existing null/length,
header/name/CRC/opcode/key/duration validations remain. Unselected builds compile
the original portable CRC loop; only the production stock17 core selects the hook.

`stock17_crc_check.py` verifies native seed/zero-length/unaligned/max-length ABI
and compares the actual selected profile validator against a separately linked
portable object over valid full profiles, every truncation and one-bit mutation
of the standard fixture, and malformed fields with recomputed CRCs. The FINAL
runtime object repeats that comparison; no native CRC call or table is modeled.
The native input, stack redzones, SP and callee-saved registers are preserved.
