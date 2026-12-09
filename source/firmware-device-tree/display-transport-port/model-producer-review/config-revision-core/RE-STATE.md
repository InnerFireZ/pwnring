# CURRENT — isolated configuration revision core

`config_revision.c/.h` implements **8 bytes of caller-owned state and252 linked M0+ code bytes**, with five public operations and zero target undefined symbols. No source hook, counter allocation, normal-model/submit provider, clock, driver, native patch or canonical edit is installed. `flash_ready=false`.

Object: `build/config-revision-m0.o`, SHA256 `411e2576a319cfe58b6ab56101edefbc5bac0085dbaf4510efdff1aaf222c7b9`. Its292 allocated object bytes include40 bytes of discarded unwind entries; the isolated diagnostic link retains all five roots in252 bytes and has no writable ELF allocation. This is **not integrated fit**: root's current168-byte append space and optional separate140-byte range are distinct inputs, not a placement receipt. Veneers24, native wrappers and missing native ports are excluded. No arithmetic fit or selection claim is made.

## State and writer contract

State is `{generation:u32, active:u16, issued:u16}`. Zero means uninitialized; `UINT32_MAX` means sticky failure. Explicit `pwn_cfg_boot_init` accepts only an entirely zero state, sets generation1, and never resets live, busy, dirty or failed state. A genuine cold-boot owner must provide that fresh state. **Actual native boot zero/init ordering and hook proof remain missing.** The API does not authenticate boot or infer an epoch. Clearing state during a live run violates the contract; no runtime reset/implicit initialization exists.

The first `write_begin` in a quiescent batch reserves the next generation. Overlapping/nested writers join that batch, receive the same future generation and distinct one-bit tickets, and keep stable reads unavailable until every ticket commits. Writers can finish in any order. Each invocation needs its own **private8-byte writer handle**, disjoint from state and other live invocation handles. Stable-read handles are4 caller-owned bytes. Native queue stamps and all persistent integration state remain unallocated.

Tickets are never reused until the batch becomes quiescent. This prevents a delayed duplicate commit from finishing a newer writer in a reused slot. Commit checks future generation, ticket shape, reserved bits and active membership; duplicate, stale, malformed and prior-batch handles reject without committing another writer.

**The limit is16 total issued tickets per nonquiescent batch, not16 simultaneous writers.** An outer writer plus15 nested writers that already finished still exhausts the batch. A further begin permanently fails closed, as does a17th simultaneously active writer. Generation exhaustion at `UINT32_MAX-1` enters sticky failure rather than wrapping. Failure disables custom stable reads/tracking until genuine boot supplies newly cleared state. The eventual source adapters must fit this explicit budget; no allocation or guessed recovery is added.

Tracking failure must **never suppress the original native setter writes or change its return behavior**. An adapter must perform the original operation regardless of `write_begin` success, commit only a successfully acquired handle, and preserve native return registers/required instruction effects. A tracking failure leaves the custom model ineligible. This core calls no native setter itself, so passthrough/ABI proof is still an adapter integration requirement. The intended shape is `tracked = begin(...); original_operation(); if (tracked) commit(...);`, with original return behavior preserved.

## Early publication is intent only

`writer.future` may label an event published before commit. It names the future configuration only if the **entire batch** commits. It is not a stable-read handle and does not license a frame built while busy. `struct pwn_cfg_read` is a distinct C type; the compile-negative fixture rejects passing a future integer directly to `read_valid`.

The consumer must obtain a successful **fresh `read_begin` after commit**, check that its committed generation matches the queued intent when processing that publication, copy the actual configuration/model source, then call `read_valid`. Zero/busy/failure rejects or defers; a different generation makes the old intent stale. Later cache/submission handoffs must retain and validate their own token.

Both host and M0 tests preserve the concrete early-publication counterexample: fields `(2,1)` can be captured while future generationG is busy, and become `(2,2)` at commitG. G matching after commit cannot make the earlier capture coherent. Only the fresh postcommit snapshot is supported. If the native consumer requires an already-built precommit frame, this core cannot qualify it; source defer/re-read is necessary. The original orientation notification inside bulk configuration remains **before final schedule writes**, and cannot represent bulk commit.

`read_valid` linearizes at its protected state check; it does not hold a lock across later caller publication or physical output. Another writer can start after validation. No display ownership, normal-frame authority, physical completion or existing backend is invented by this core.

## PRIMASK and proof

Only bounded, loop-free accesses to the8-byte state run under saved PRIMASK. Target code uses `MRS PRIMASK; CPSID I` and restores the exact prior value with `MSR PRIMASK`; private handle stores follow restoration. It performs no opaque work while holding its own mask. A caller that entered with mask1 remains masked; the core does not unmask that caller. Original writes/calls occur outside this core between begin/commit.

The contract assumes aligned, valid, private/disjoint pointers and ordinary single-core APP/timer/maskable-IRQ use through these APIs. It does not claim exclusion from NMI/HardFault, DMA or external memory mutation. Actual native hook contexts remain to be qualified; this component does not supply them.

Existing focused checks passed before the final documentation freeze; no extra suites were rerun:

- **191 ASan/UBSan host assertions**: overlap/nesting/out-of-order completion, duplicate/stale/malformed handles, same-value ABA, unfinished writer rejection, early intent/fresh snapshot, initialization, both ticket-exhaustion patterns, generation overflow, and prior PRIMASK0/1.
- **205 actual compiled M0 calls**, checking every observed state access under PRIMASK1, exact prior-mask restoration, native saved registers/stack and state canaries.
- Two modeled preemptions requested while state access was masked and delivered after restore to0. One changes revision before a reader returns; its snapshot rejects. One joins/completes another writer before the first begin returns; the first stays busy. A prior-mask1 request is not delivered. Saved CPU contexts and a lower disjoint stack model interleaving; no actual ring IRQ delivery is measured.
- Cortex-M0+ v6S-M/Thumb1 audit, zero undefined target helpers and zero writable ELF allocation. Maximum observed masked span33 instructions is **not a hardware latency bound**. Future-token/read-type confusion fails compilation.

Reproduce with `/usr/bin/python3.13 check_revision.py`. `checks.json` pins exact source/object hashes and results; `commands.json` records build commands. Test source includes the compile-negative command. Diagnostic ELF/host executables are temporary; only the isolated object is retained here. No prior firmware/packing suite or production selection is changed. Root review of this API, ticket capacity, genuine boot hook and source transaction/packing integration is the next step.
