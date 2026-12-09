Root reviewed the source and repeated191 sanitizer assertions and205 compiled
M0 calls. The8-byte state and252-byte linked component are accepted for further
isolated adapter work; no native provider, hook or allocation is selected.
Object SHA256: `411e2576a319cfe58b6ab56101edefbc5bac0085dbaf4510efdff1aaf222c7b9`.

Begin reserves a batch generation and unique ticket; all outstanding writers
must finish before reads become stable. Previously issued tickets are not reused
inside a batch. Duplicate/old completion, ABA and both overflow cases are covered.
Exact prior PRIMASK is restored. Original native writes and return behavior must
continue even when tracking fails; custom reads then remain ineligible.

The caller contract still matters:

- State and each live8-byte writer handle are aligned, private and disjoint.
- The limit is16 tickets issued in total before quiescence; failure is sticky.
- Early future tokens identify intent. Fresh committed reads must precede frame
  construction; validation is a point-in-time check, not a wire reservation.
- PRIMASK exclusion assumes privileged single-core maskable contexts. Actual
  hooks, privilege and genuine cold-boot initialization/order are not proved.
- NMI, HardFault, DMA and external mutation are outside this primitive's scope.

The252 bytes exceed the current168-byte append headroom. The separate140-byte
option, native wrappers, veneers and both missing display ports still need an
actual combined layout. No full-fit, physical or boot result is implied.
`flash_ready=false`.
