# Architectural IRQ and private-storage preparation

irq_m0.c uses ARMv6-M MRS PRIMASK/CPSID I/MSR PRIMASK with memory clobbers, exact
saved-mask restoration and no vendor address.28 compiled-M0 calls verify nested
masks, saved registers/SP, real queue wake masks, private layout and redzones.
M0 instruction audit permits only PRIMASK MRS/MSR register forms in addition to
existing BL; no BASEPRI, IT, CBZ or other unsupported wide operation is accepted.
Actual interrupt delivery/producer contexts/NMI exclusion remain unverified.

Private allocator uses one exact2108-byte state. Its2124-byte ARM prefix includes
8-byte anchor,8-byte allocation/readiness metadata, state at16. Queue600 is separate;
2724/3024 proposed private span leaves300. No source RAM address/linker placement
is supplied by this generic allocator. Selected stock17_boot.c now provides the
guarded target address after its exact BSS/queue placement and cold-init checks;
BOOT-BINDINGS.md records the mandatory hook/layout and remaining physical limits.

Initialization accepts only already-zero aligned region AND zero queue before
callbacks. Dirty/live state is not cleared. Exact-size allocation is once-only;
foreign frees, committed and occupied anchors are preserved. No heap/live reset.
Six sanitizer fixtures include full actual private+queue+runtime integration.
Integrated boot adds two actual-stock/FINAL-runtime RAM preservation patterns;
time and controller acceptance are explicitly modeled. The latest integrated
boot check executes the actual selected boot wrapper/provider and refuses missing
expanded BSS or a wrong queue address.

Review candidate adapters are excluded; necessary guarded security staging is
reused once. Current totals/dependencies are in PREPARATION-GATES.md and the
source/object-hashed release-status.json. The boot hook's source contract is bound;
no full image or device qualification is inferred; flash_ready=false.
