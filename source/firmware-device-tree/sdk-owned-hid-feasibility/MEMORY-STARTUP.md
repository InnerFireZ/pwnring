# SDK-owned HID: memory and selected startup comparison

The supplied keyboard project is a concrete source foundation, but its unchanged EVB memory configuration is **not compatible with the qualified current-ring image geometry**. This is a source/configuration comparison, not a build, chip identification or boot test. No canonical source, validator, allocation or firmware artifact changed; `flash_ready=false`.

This chunk reads only three additional SDK units: `board/evb/keyboard/gcc/Makefile`, `board/evb/keyboard/mem_config.h`, and `board/evb/keyboard/flash_map.h`. The earlier app-task, startup and linker files are reused. All six hashes are recorded in `memory-startup-checkpoint.json`; the earlier checkpoint remains unchanged.

## Selected inputs, not an already generated linker contract

The Makefile selects `app.ld` with `ENCRYPTION=0`, the previously reviewed `startup_rtl876x_gcc.s`, and `src/mcu/rtl876x/system_rtl876x.c`. It compiles with `-mcpu=cortex-m0plus -mthumb -mfloat-abi=soft`, forcibly includes `app_define.h`, defines `SUPPORT_ALONE_UPPERSTACK_IMG`, and selects `upperstack_0_0`, `rom_symbol_gcc.axf`, `gap_utils.a` and `bee3_sdk.a`. Neither `SystemInit` implementation nor the forced header/library implementations were read in this bounded chunk.

`app.ld` imports `mem_define.ld`; that file is absent in the supplied keyboard GCC directory. The Makefile would generate it using `../../../../tool/memory_icf/MemDefine ../ gcc ./`. The generator was not executed or inspected. Consequently the values below are the explicit selected project's configuration inputs, not a claim that the missing generated file or its transformation has been verified.

| Item | Keyboard project configuration | Qualified current-ring comparison |
| --- | --- | --- |
| Application bank | `APP_BANK=0`; bank1 application address/size are zero | No alternate bank is inferred. |
| Bank0 application | `0x832000`, size `0x25000`, end `0x857000` | Current image base `0x826000`, maximum staged size `0x24000`, end `0x84a000`: SDK base is `0xc000` later and its admitted size is `0x1000` larger. |
| Image body/header | SDK linker emits vendor image/header sections | Current executable base `0x826400`; the first `0x400` image bytes are occupied header structures. Current body geometry is `0x23c00` bytes, not spare header space. Header/loader equivalence is unproved. |
| Upperstack and staging | SDK upperstack `0x80e000..0x832000`; temporary OTA area `0x85b000..0x880000` | Current image base falls inside the **SDK-configured** upperstack span; current recorded staging base is `0x84e000`, inside the SDK-configured application span. This does not identify the ring's actual upperstack or prove a boot-copy route. |
| Global origin/size | `0x207c00`, `6 KiB`, end `0x209400` | Current qualified global arena is `0x207c00..0x20ec00` (`28 KiB`). Retained stock BSS `0x208754..0x20df68` extends past the SDK global end and into its nominal heap. A replacement cannot combine this layout with retained stock globals/helpers without an explicit compatibility plan. |
| Configured heap | `59 KiB - 6 KiB - 2 KiB = 51 KiB`, starting after globals at `0x209400`, ending `0x216000` | A declared SDK budget, not measured ring heap availability. Existing RAM receipt proves the current global/private layout, not this heap reservation. |
| Linker heap | `65 KiB - APP_GLOBAL_SIZE = 59 KiB` at `0x209400`, end `0x218000` | **Internal 8 KiB disagreement** with `mem_config.h`; neither value may silently win. |
| Cache | Config size zero, address `0x216000`; linker origin `0x21c000` | Zero size makes this a latent address disagreement (`0x6000`), not proof of an active overlap. |
| Reserved RAM / vectors / reset stack | Config RAM `0x200000..0x216000`, reserved `29 KiB`, upperstack globals `2 KiB`; linker RAM vectors at `0x200000`; startup `_estack=0x203800` | Reservations and actual vector/stack/ROM/RTOS coexistence require a matching target contract. A common global origin alone is insufficient. |

The SDK header's `512 KiB` flash and `88 KiB` data-RAM declarations are EVB configuration facts, not physical-capacity measurements of the ring. Stock12 and stock17 matching SDK1.4.1/commit `0x1201a39e`/ROM UUID metadata justify comparing this SDK family, but do not validate this board map or transition.

## CPU and functionality conclusion

The Makefile's M0+ selection is concrete and agrees with the conservative subset used for the current custom object. The selected startup source nevertheless contains `.cpu cortex-m4` and an RTL8762C comment. These are conflicting source/build declarations to reconcile, not evidence that either chip identification is physically correct. Existing M0+/Thumb1 validators remain intact; library/startup instruction and ABI compatibility have not been audited here.

The same selected source list includes keyboard HID, BAS, DIS, OTA, key/button, LED and ordinary IO/pinmux modules. Together with the previously reviewed owned APP task, that makes an application-owned HID/notification architecture plausible. It does not establish ring-specific UART/text framing, LED/button wiring, charging behavior or callback buffer/connection-instance ordering. The SDK's 1024-byte task stack plus 64-byte event payload alone exceeds the current spare private 200 bytes, so this is a whole-application RAM/layout task, not a drop-in addition to that tail. No complete application size or RAM use has been measured.

**Decision:** do not use the EVB configuration unchanged and do not start a rewrite on the assumption that matching SDK metadata proves boot compatibility. A source-owned application remains technically plausible after obtaining/reconciling: (1) current board bank/patch/upperstack/FTL/staging and image-header/loader contract, including stock12-to-new-image acceptance; (2) authoritative global/heap/cache/vector/stack reservations and the heap-formula disagreement; (3) matching `SystemInit`, forced `app_define.h`, CPU selection and ROM/upperstack library ABI; and (4) ring peripheral clock/pinmux/UART-text/LED/button/charging definitions plus service-callback ownership/lifetime rules. These are specific target inputs, not a request to reopen held native workflows. No build, generator, device operation, rewrite or feature cut occurred.
