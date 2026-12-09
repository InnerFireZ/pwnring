# CURRENT — finite ordinary producer-alias classification

Current stock17 original SHA256 `2d0f480efde36a17bdd1896020fff2a4f2b3105da72077b1d0b9664a29aaf1c2`. This folder adds read-only reference/fixture evidence. No hook, counter allocation, native queue change, custom600-byte queue/private-prefix change, driver, canonical code edit, device operation or firmware image. `flash_ready=false`.

## Chunk1 — five ordinary read units

| Unit | Exact local accesses | Charging bit0 classification |
| --- | --- | --- |
| `828b3a..828b56` interior update tail | Read/update byte `209a9d` at `828b3e/44`; calls `83091e` at `828b46` only on change, then wake boundary `827128` | No direct charging-byte store. **Structure-base escape:** R1 remains `209a9c` at the opaque `83091e` call. Its possible mutation contract remains unknown; body not followed. |
| `828b56..828b64` getter | Reads byte `209ab0`, clamps values above100, returns | Read-only local body; does not read or write charging flag. This is the getter used by formatter selector5; field semantics are not inferred from its frame. |
| `828b64..828b74` setter | `828b6a` writes byte `209ab0`, then calls opaque notification `82c7c2(12)` | Other-field store only. Notification side effects are not proved. No observed direct/fixed-pointer entry references; no claim that indirect calls are impossible. |
| `828b74..828b7e` getter | Signed halfword read at `209aa6` | Read-only local body; distinct from flag byte `209aa4`. |
| `828bec..828bfe` initialization tail | `828bee` writes byte `209a9c`; `828bf0/4` forms `209aa4`; `828bf6 -> 3f914` clears16 bytes `209aa4..209ab4` | **New silent charging clear.** It bypasses setter `828cda` and makes no notification call in this tail. A generation/invalidation hook only at `828cec` would miss this path. |

The fifth unit contains two adjacent literal loads, resolving six of the13 pending charging-base loads within five read units. The zero operation's ABI is independently named `__aeabi_memclr/__rt_memclr` at Thumb `3f915` in the supplied SDK `app.map`. The fixture models that existing helper contract; no ROM implementation was followed. The whole initializer head at `828b7e`, its peripheral configuration, and call-context/order are not executed or inferred. Its one observed direct caller is `828cb6`; that caller body is not expanded. Consequently, the clear is not assumed to be cold-only.

Ten focused native cases pass: changed/unchanged update tails; two clamped getter values; three other-field writes; two signed getter values; and the initialization-tail clear. Two interior-tail fixtures explicitly construct valid saved-register/local frames. All cases check saved-register/stack/redzone preservation and the exact surrounding state region. Opaque `83091e`, `827128`, `82c7c2` record arguments and return; their side effects are deliberately not asserted. No earlier suites are rerun.

`chunk1-checks.json` pins each unit, the SDK map and parent evidence, records all boundary substitutions and entry references. `chunk1-functions.txt` contains only the five selected unit listings. The observed getter callers and initializer reference are metadata, not permission to follow unrelated native caller chains.

Remaining charging-base load sites after this chunk: `8288a8`, `8289bc`, `828a00`, `828a1c`, `828a30`, `828a64`, `828bfe`. Existing charging getter/setter and adjacent already-read getters are not repeated. Relevant configuration aliases remain pending. Global finite producer-store closure remains false until these exact references and the escaped helper contracts are classified or explicitly bounded.
