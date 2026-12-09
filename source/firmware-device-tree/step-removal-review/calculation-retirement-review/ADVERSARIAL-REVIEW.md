# Independent final check of frozen 676-byte proposal

No new retained reader, numeric boundary escape or return/stack regression was
found in these three checks. Contract SHA256 remains
`f4e3be9b1ac66cbdb0bdd2a1e597245cf6d17b50dda7325d7c97f1257ede5a3e`.
The contract, source checkpoint and prior proof receipts are unchanged.

1. **Live reinitialization/profile updates:** four original-versus-patched pairs
   combine native initializer `83f5c8` and profile update `83f820` in both orders,
   for profile modes3/5. Excluded state is deliberately different (`37` versus
   `a5` patterns); common smoothing starts at5000. No excluded field is read by
   these retained paths, retained globals and R0 returns agree, and mixed
   accumulators remain untouched. Poisoned calculation interiors are not read
   or executed. Thus `cold_initialization_only` should mean the replacement is
   present before firmware execution, excluding hot replacement of arbitrary
   live calculation state. It must **not** mean disabling original later
   reinitialization calls. Their unchanged 348-byte clear remains necessary.

2. **DF7e/DEE4 bounds and inherited state:** the exact disjoint reached-address
   sets from the pinned root calibration receipt are used, including the shared
   local tail. Thirty-two actual native executions vary inherited R1/R2/R3/R12
   and APSR flags while holding declared inputs fixed. Declared results agree,
   all executed addresses stay in their qualified sets, no application-state
   access occurs, and saved registers/SP/redzones survive. This supplements,
   rather than replaces, the root's all-CFG memory/frame/liveness proof. It is
   not an exhaustive numeric-correctness claim.

3. **Mixed16-bit accumulation/order:** three native sequences place a step
   weight255 before an actual independent contribution638, with starting values
   `0`, `fff0`, `ffff`, then drain using preserved `83f584`. The independent
   increment agrees modulo16 in both variants; the drained difference is255
   modulo16 and both accumulators clear. The existing 168-instruction cadence
   proof establishes that both drains dominate the sole independent-producer
   call, independently of pending steps. These synthetic boundary values are
   not claimed to be reachable cold-state histories. No claim of identical
   report timing or unwrapped integer attribution across mixed overflow follows;
   only the step-weighted contribution is intentionally omitted.

Reproduce with `python3.13 check_adversarial.py` from this directory. Results are
in `adversarial-checks.json`. No large unchanged suite was repeated. Existing
synthetic-input, magnitude-sqrt, exact clear-boundary and computed-reference
limits remain. No canonical changes, firmware image, hardware or approval claim;
`flash_ready=false`.
