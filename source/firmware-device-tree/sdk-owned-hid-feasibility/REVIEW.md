# SDK-owned HID application: bounded source feasibility

**A real SDK-owned keyboard application task is available; a current-ring replacement is not qualified by these inputs.** Owning the application could establish its own event/state lifetimes instead of adapting unknown native callbacks. The three reviewed units establish a task/queue mechanism, not complete service-callback connection-instance ordering, a ring BSP, executable fit or boot compatibility. No rewrite, toy provider, feature removal, native investigation, compile, device action or allocation occurred. `flash_ready=false`.

Only three supplied BEE3 SDK1.4.1 units were read:

1. `src/app/keyboard/app_task.c`: actual keyboard application task and queue loop.
2. `src/mcu/rtl876x/arm/startup_rtl876x_gcc.s`: reset/vector startup.
3. `board/evb/keyboard/gcc/app.ld`: keyboard image and RAM layout rules.

## What source ownership really supplies

The keyboard sample creates its own priority1 task with a1024-byte stack. In that task it creates a32-entry IO queue and64-entry byte-event queue, calls `gap_start_bt_stack` with those queues, calls `driver_init`, then dispatches IO handlers and `gap_handle_msg` sequentially from one receive loop. This is a concrete application-owned serialization point. New script upload/validation/physical-run/cancel/exit handlers could live in an owned application domain; placement overlay/restore is not needed.

It is not already a lifetime-safe implementation of PWNRing's required safeguards. The file does not contain service callback registration/delivery or a connection-instance token contract. Queueing `T_IO_MSG` is not proof that any pointed-to buffer was copied or retains its source lifetime. Task/queue creation results are unchecked; `app_send_msg_to_apptask` can copy an IO message and then fail to send its event, leaving a partial enqueue. A new application must own immutable event data, handle this failure, validate instance/token lifetime and explicitly gate activation. Sequential calls in this file alone do not prove vendor callbacks cannot arrive from another context or after identifier reuse. No existing native callback prototype or epoch is fabricated.

## Exact target comparison

| Qualified current-target fact | SDK-source implication |
| --- | --- |
| Current stock12/17 metadata both identify SDK1.4.1, commit1201a39e and ROM UUID `f94c6b7e11c5eb118282f74a0c0cef5b` | A justified SDK-family starting point; matching build metadata does not establish loader, board or callback compatibility. |
| Application image base826000, executable base826400; admitted maximum staged image24000h ending84a000 | A whole replacement would have at most146432 bytes after the1024-byte image-header span. This is geometry, not a measured SDK-app fit or boot-copy proof. |
| Saved HID-only64e candidate:13419 custom flash bytes,292 append bytes free,200 private bytes free in a3024-byte arena | The SDK task's1024-byte stack alone does not fit the spare private arena. Stack plus byte-event payload is already1088 bytes, before32 IO objects, queue controls or required app state. OS allocations normally need a separately qualified heap budget; lack of private space is not proof the device has no heap. |
| Qualified current global arena begins207c00 and spans28672 bytes through20ec00 | SDK linker uses the same global origin207c00. Actual `APP_GLOBAL_SIZE`, `APP_ADDR`, `APP_SIZE`, and cache reservation come from **unread `mem_define.ld`**, so no board-specific size/bank match is claimed. |
| Existing package/ELF pipeline qualifies the added code as M0+/Thumb1 | SDK startup explicitly declares Cortex-M4/RTL8762C and branches to `SystemInit`. That is an unqualified startup/build configuration for this pipeline, not proof of a different physical CPU: the safe compiler subset is not a hardware measurement. |

The linker also places vectors at200000, provides data/zero/copy symbols and a heap formula ending218000, with cache origin21c000. Startup sets initial stack203800 and delegates immediately to `SystemInit`. Their target-specific reservations, implementation and ROM/RTOS relationships are not established by the three files. No M4 library/startup is accepted merely by weakening the current ELF guards.

The292-byte append limit applies to adding code while retaining the current stock-based application. A whole SDK application is a different image/layout task and cannot be judged by that append remainder alone. Conversely, its larger nominal whole-image geometry does not authorize overwriting retained board functionality or reserved RAM.

## Concrete prerequisites for a real current-ring application

- A current R11C board configuration: CPU/ABI/compiler and compatible ROM/patch-library selection; actual flash-bank/image macros; global/heap/cache/vector/stack reservations; clocks, pinmux, physical button timing, charging/power and the basic display/UART transport. The EVB `driver_init` call is not a ring BSP.
- The owned HID/application integration and vendor callback contract needed to tag the **actual** connection instance and copy data before lifetime ends. Owner/epoch/token safeguards, physical arming, cancellation/exit and no auto-run must remain. This is new SDK application development, not permission to resume held native authentication/lifecycle work.
- Target-compatible UART/upload and update behavior plus an actual link/RAM map for the required core and board features. The sample task does not establish those implementations; none may be dropped to claim success.
- A current stock12→new-image acceptance/commit/reset/boot contract preserving required image identity/header fields and board initialization. Existing metadata/package checks do not prove that transition or recovery. Startup source naming alone supplies neither.

These are specific missing board/boot/callback inputs. A source-owned architecture is technically meaningful, but the supplied three-unit slice cannot truthfully establish that a complete own-task HID firmware retains required functionality within this exact target. No final application or image is produced. `checkpoint.json` pins the three SDK units and existing qualified metadata/selection receipts; no older-ring offsets or new native bodies are used.
