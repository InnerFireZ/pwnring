# CURRENT — fixed bulk/defaults source-owner prototype

`owner_wrappers.S` has two explicit entries sharing one bracketing implementation: bulk calls its qualified PUSH/resume proxy; defaults calls the **untouched original83b29e entry**. There is no generic callback/provider API. Both use the frozen8-byte revision core, begin before the original operation, and commit only after its original return. Tracking failure never suppresses native writes/calls or replaces native return observables.

The real relocatable prototype is **136 wrapper bytes +8 conditional bulk-veneer bytes +4 bulk-proxy bytes**. The existing252-byte core is reused, not changed. `UNBOUND_pwn_cfg_revision_state` is the only combined undefined symbol. State, native caller routing, slots and production integration remain unallocated/uninstalled. `flash_ready=false`.

## Routes and coverage limits

The new finite coverage evidence supports bulk, every defaults invocation and standalone scalar12. This fixture leaves scalar0's original entry intact; no separate brightness/orientation hook is used. It retains the real frozen scalar12 redirect/provider. Historical scalar0 code/veneer bytes remain available in the diagnostic ELF solely to preserve the previously frozen fixture span; they are not routed or selected as an additional owner. No historical scalar or bulk-only source is edited.

Bulk uses the same conditional slots as the earlier real prototype: veneer `83a854..83a85c`, proxy `83a85c..83a860`, after the existing16-byte scalar span. Its only original-body substitution is the emulator entry B16; all native body bytes remain in place.

**Defaults cannot use the same entry B16 route to CALLBACK_F.** From `83b29e`, the bulk veneer is2638 bytes backward from the branch PC, exceeding B16 reach. Even CALLBACK_F's closest end is outside reach; its proxy could not B16 back to defaults either. This prototype therefore supplies an explicitly callable defaults wrapper which calls the original full function normally, without moving its PUSH, literal load, stores or approved page patch. It does **not** install a defaults callee-entry hook or reroute a caller.

The sole observed original direct defaults call is `8272b0 ->83b29e`, as pinned by the coverage proof. Redirecting that BL to the explicit wrapper is a possible separate finite hook proposal; it remains unimplemented/unreviewed here. Actual coverage of every defaults invocation requires approved routing plus the same discipline for any new custom caller. An uninstalled wrapper alone does not qualify native tracking.

The diagnostic fixture uses either stock default page3 or the already approved page1 instruction at `83b2a6`, identically in original/wrapped comparisons. Both are preserved. Ordinary repeated defaults calls advance generation2→3; they never reset or reinitialize tracking. Genuine boot zero/init ordering remains a separate actual-hook prerequisite.

## Return, transaction and mask behavior

Both source entries capture entry input state, own a private aligned8-byte writer, and align every C-core call for incoming SPmod8=0/4. After the unchanged native operation, shared code saves **actual post-body LR/R0–R3/R12/APSR** before committing; final POP-PC returns through the original caller address while restoring the native post-body LR. Native callee-saved registers and SP are preserved. Core results never leak as native return values.

Bulk notification still precedes final schedule stores; outer tracking stays busy until afterward. Defaults tracking stays busy through notification and all three declared opaque helper calls `83b6d4`, `83b32a`, `83adf4`, and commits only after normal original return. Each modeled boundary invokes the actual compiled stable-read API and observes ineligibility while the source transaction is active. No new owned PRIMASK region spans these calls; exact caller PRIMASK is restored before them. The real helper bodies, asynchronous effects and physical initialization are not presumed harmless or proved.

Uninitialized/sticky tracking and ticket exhaustion during notification preserve all subsequent native writes, helper call ordering and return state; the custom model remains unavailable. An existing outer writer remains busy after either owner returns and only becomes stable after its own commit. Future-generation values remain intent only: this adapter does not qualify a frame built before commit or supply a normal-model/submit backend.

## Measurement and checks

- **40 paired cases /80 native executions** compare both owners against their original functions across ready, existing outer writer, uninitialized, sticky and mid-operation exhaustion states; incoming SP0/4; prior PRIMASK0/1; flag variants; valid record variants; and preserving/clobbering opaque return models.
- **Two repeated-default cases add four wrapper executions**, proving no tracking reset for stock3 or approved1 defaults.
- All R0–R12/SP/LR/APSR, configuration writes/order, notification arguments and default helper arguments/order match their original operation under the declared boundaries. No native body is cloned or skipped. The source wrappers preserve the original-operation result even when bookkeeping fails.
- Observed known stack is **84 bytes** (80 for incoming SPmod8=4). Wrapper-owned frame is at most56 bytes; begin/commit core frames are28/16. No redundant scalar0 wrapper is nested. Real opaque-helper stack and total native task/IRQ headroom remain unmeasured; test-only observer probes are excluded.
- Exact M0+ Thumb1 audit; selection guard and unresolved-state executable-link guard reject. Fixture-only state address201000 is explicitly synthetic, with privileged CONTROL0. Actual native privilege/context, boot hook and default caller routing remain unproved.

`checks.json` pins the40 cases, repeated calls, frozen core/scalar inputs and ELF/object audits. `commands.json` normalizes temporary directory names for stable replay. The object is `build/owner-wrappers.o`; combined `build/owners-and-core.o` deliberately remains unresolved. Neither conditional CALLBACK_F space nor its occupied NAME helper is allocated or modified in a real layout. This is no integrated fit, firmware image, activation or hardware result. Core, historical prototypes and canonical runtime/packing sources remain unchanged.
