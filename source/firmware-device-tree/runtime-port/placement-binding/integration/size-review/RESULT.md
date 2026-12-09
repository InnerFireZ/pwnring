# Two bounded bridge-only size probes

The simple getter-only variant saves12 bytes and passes the full changed staged
suite. No source or receipt in frozen16307, canonical64e or prepare.py changed.
Nothing is promoted.

| Variant | Bridge flash | Savings from574 |
| --- | ---: | ---: |
| Remove redundant early runtime_anchor_port check |562 |12 |
| Same change plus noinline on five shared helpers |562 |12 |

Both produce the exact same standalone bridge object
645837b7a975143bb123b114407c4e937d38491173386b597077183b1145ae95.
The helpers were already shared. There is no extra benefit from annotations, so
the simpler first variant is the candidate. No more compiler probes were made.
No LTO, new whole-program deletion, ICF, ABI/root reduction or bounds change.

## Why the early getter is redundant

The real unchanged orbit_runtime_state calls runtime_anchor_port and returns a
non-null state only when that anchor exists, its cookie matches, the committed
state pointer exists and the state pointer is aligned. The real anchor getter
itself checks private-provider existence/alignment and PRIVATE_READY.

For non-null s, orbit_runtime_state()==s therefore already implies the removed
anchor-nonnull predicate. NULL/non-operational s and equality with the committed
state remain checked. Readiness/anchor predicates have no side effects; private
readiness is initialized before callbacks and not reset by a live runtime. The
change does not substitute a weaker mock getter or bypass PRIVATE_READY.

The existing refusal cases execute the actual core/private-provider logic:
unready provider, invalid cookie, non-operational and impostor state preserve
placement storage. The unmodified getters retain their alignment checks too.
All six old runtime variants and231 new ASan/UBSan assertions per variant pass;
the same231 compiled M0 assertions pass, including failed-RESTORE retry guards.
This is proof of the supplied source behavior, not hardware RAM ownership.

`validate_variant.py` reuses the frozen check_staged.py with only the bridge
source and artifact-output paths redirected. It does not edit test assertions.
test-adapter.json records those substitutions. Variant checks.json records the
actual compiled source hashes; all original frozen input/report hashes are
verified unchanged afterward. The noinline variant's identical binary needs no
second execution campaign and is not selected.

## Exact candidate and remaining size problem

`remove_redundant_getter/build/placement-staged-candidate.o` is
168ef091815255d3b28852a0164c2871ef51b621633127465a63c35ce2772f0d.
It contains14775 raw flash bytes,12 fewer than frozen16307. All27 roots/both
staging exports, the two UNBOUND ports runtime_placement_model/submit and44-byte
tail record20eb38..20eb64 are unchanged. Runtime2108/prefix2124/queue600 remain;
private free156 and zero new writable ELF allocation remain.

The frozen16307 fit receipt gives14368 bytes of nominal raw capacity across the
reviewed ranges. The new current raw lower-bound deficit is therefore407 bytes,
before backend implementations or actual placement padding. No new executable
fit is claimed: unresolved peripheral ports and remaining native contracts still
refuse release. The12-byte improvement does not solve that problem.

Measurement commands/source hashes are in measurements.json; the positive
variant's full test/command receipts are beside its copied source. The two-probe
branch is complete. `flash_ready=false`.
