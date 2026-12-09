# Selected SDK startup: minimal target-configuration plan

Source ownership is real: the selected `SystemInit` passes application global/heap/cache sizes to `update_ram_layout`, initializes the linked C data/BSS, and installs the application entry callbacks. The supplied project remains dependent on the matching vendor boot/OS/upperstack environment. A compile-only M0+/soft-ABI compatibility experiment can proceed without executing code or inventing a board map. A target-linked, boot-compatible application is not yet justified.

This chunk reads exactly three new supplied units:

| Unit | SHA256 |
| --- | --- |
| `src/mcu/rtl876x/system_rtl876x.c` | `3efbe81124e93c8b7d34d4b6ad6ab864ad8922518bb9acd41707c7962f811234` |
| `inc/platform/app_define.h` | `f5dc7d9bb9d752b28866728ea9b3db0f328549c0b10f42de79139e791e0457e7` |
| `board/evb/ble_peripheral/gcc/mem_define.ld` | `ee15b17764c53d764247e651dcfaa4f25725684a4778b0c7865b2c9b00529020` |

## What initializes and reserves memory

`SystemInit` lines635–651 checks vendor mode/stack state, installs `pre_main`, upperstack and application callbacks, then calls `update_ram_layout(APP_GLOBAL_SIZE, HEAP_DATA_ON_SIZE, SHARE_CACHE_RAM_SIZE)`. The implementation and target conformance of that imported API are not inspected. Lines863–868 call `ram_init`, then an optional `os_patch` callback. Thus this is an application-entry protocol within vendor startup, rather than evidence of a self-contained bare-metal reset sequence.

For GCC, `ram_init` lines490–514 copies the linker-defined RAM RO/RW regions and zeros linker-defined BSS. It does not arbitrarily zero the entire application arena. `pre_main` lines934–960 disables interrupts, initializes cache data and updates vectors before its optional callback. `AppUpdateVectorTable` uses RAM base `0x200000`, conditionally calls the imported vector initializer, and selectively replaces handlers while skipping initial-SP and Reset slots. The startup `_estack=0x203800` word therefore does not itself prove that the vendor application-entry path installs that SP. Existing reset-stack/vector/ROM reservations remain target prerequisites.

The source's `malloc`/`calloc` wrappers use `os_mem_alloc`/`os_mem_zalloc(RAM_TYPE_DATA_ON, ...)`. This makes `HEAP_DATA_ON_SIZE` passed to `update_ram_layout` a relevant runtime budget. It also qualifies the earlier heap observation: `app.ld`'s larger `HEAP_DATA_ON` MEMORY extent is not automatically an allocation of the whole extent. Its output section keeps `.heap` inputs and sets `__HeapLimit` to that section's actual end. The 8KiB disagreement remains a configuration boundary to reconcile, but source does **not** prove an active heap overrun merely from those two formulas.

The forced `app_define.h` contains `UNUSED` and interrupt-name aliases. It supplies no CPU, board, RAM-size or flash-bank overrides. The existing generated **ble_peripheral**, not keyboard, `mem_define.ld` explicitly contains APP address `0x832000`, APP size `0x25000`, globals `7KiB`, cache `0`. It confirms the four generated linker symbols, but is not interchangeable with the keyboard's `6KiB` C configuration or a current-ring map.

## Smallest coherent target-configuration change set

The following is a plan, not an applied board configuration:

| Configuration point | Target constraint / required action |
| --- | --- |
| Selected `APP_BANK` and `BANKx_APP_ADDR`/`BANKx_APP_SIZE` in `flash_map.h` | The selected application/header base must be `0x826000` and maximum admitted image size `0x24000`, ending `0x84a000`. The physical active-bank/upperstack/patch/FTL map is still required; do not simply move the EVB upperstack or assume bank0 is the target's active bank. |
| Generated linker `APP_ADDR`/`APP_SIZE` | Must agree with those selected C/header values. Regenerate from reviewed target inputs; do not reuse the peripheral's `832000/25000` output. |
| `APP_GLOBAL_SIZE` in C and generated linker input | A conservative current-target arena is `28KiB` at `0x207c00..0x20ec00`; keep both consumers identical. A smaller replacement budget would require measured linked usage and a revised reservation proof. The spare private200B is not the whole device's RAM budget. |
| `HEAP_DATA_ON_SIZE`, `UPPERSTACK_GLOBAL_SIZE`, `DATA_RAM_*` | Preserve the qualified global arena; obtain the matching vendor reservation/heap contract before selecting the runtime heap. Applying the SDK formula with globals28KiB and upperstack2KiB produces29KiB (`29696`) from `0x20ec00` to `0x216000`, but this is **conditional arithmetic, not a qualified current-ring heap**. The declared88KiB RAM,29KiB reservation and upperstack2KiB remain SDK board inputs. |
| `SHARE_CACHE_RAM_SIZE`/address and linker heap/cache origins | The existing project requests zero cache. Do not enable it or rely on the linker `0x21c000` versus configured `0x216000` address until the target reservation is known. Align the linker heap extent with the selected runtime contract rather than silently choosing the larger65KiB formula. |
| Header/startup configuration | GCC's raw source header initializer uses `exe_base=SystemInit`, `load_base=0` and selected `BANKx_APP_ADDR`. Current stock metadata records executable/load base `0x826400`, image base `0x826000`, control`0x0981` and its occupied1024B header span. Exact section placement/postprocessing and boot acceptance must reconcile these fields; no assumption that raw source initializers equal the finished vendor package is made. |

The target-specific flash map must also supply the real upperstack image and its matching globals, FTL/data reservations, and staging address. The configured EVB512KiB flash and88KiB RAM are not chip measurements. Header/SDK/ROM UUID similarity is useful provenance, not a replacement for the stock12-to-custom startup/update contract.

## CPU and bounded compilation decision

Reusing the already-reviewed startup shows only three instruction forms: literal `LDR R0, =SystemInit`, `BX R0`, and the default-handler self branch. These are supported by the conservative M0+/Thumb1 subset; the `.cpu cortex-m4` directive and stale RTL8762C comment do not correspond to any M4-only instruction in this assembly file. A matching isolated assembler copy can select M0+ without needing to weaken the existing validators. The directive can still affect object architecture attributes, so the unmodified file must not be waved through an M0 validator by filename or instruction-count argument.

This is narrower than qualifying the whole startup environment. C header intrinsics, `SCB->VTOR` availability/vector behavior, imported boot/OS APIs, ROM symbol addresses and selected precompiled libraries require their real matching CPU/ABI/reservation contract. No compiled object or imported library was audited here, and no physical CPU identification is asserted.

**Proceedable next source action:** an isolated compile-only check of the real application/SystemInit/startup units against the supplied headers, with explicit M0+/Thumb/soft flags and an M0+ startup-copy directive, reporting missing definitions or unsupported instructions as failures. It need not link, execute, allocate target RAM, postprocess a header, substitute imports or guess GPIO/clock values. It can establish source/compiler compatibility and object size, not current-ring readiness. No such compilation happened in this chunk.

**Still required before target linking/implementation:** the authoritative current board memory/active-image/boot header contract; matching ROM/upperstack library ABI and CPU/vector configuration; and the ring's actual clock/pinmux/UART-text/LED/button/charging definitions. Owned task/service callbacks also need their buffer ownership and connection-instance ordering specified. HID, notifications, text, LED and physical controls remain intended functionality; no health/gesture feature decision is inferred from this review.

No new build, generator execution, device operation, canonical source edit, image or approval occurred. The first two review checkpoints stay historical; `flash_ready=false`.
