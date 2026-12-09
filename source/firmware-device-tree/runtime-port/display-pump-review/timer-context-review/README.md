# SDK software-timer callback context

The supplied SDK documents a **FreeRTOS software-timer task at priority6**, distinct
from APP tasks at priorities1–4. This supports treating a software-timer callback
as a separate producer under that SDK architecture; it does not establish that
the actual ring callback `0x83afe7` runs there or shares APP serialization.

Three bounded source/document checks were performed:

1. **Public API and existing call correspondence.** `inc/os/os_timer.h:100–168`
   describes expiry invoking the supplied callback, documents a
   `void callback(void *)` prototype, interval milliseconds, and periodic reload.
   It does not name the callback task, ISR status, blocking rules, or the creator
   task as its execution context. The supplied `app.map:975–977` labels
   `0x13635/0x13671/0x13695` as create/start/restart. Existing saved wrapper proof
   maps `0x829c90` to those imports. No ROM body was inspected or executed here.

2. **Supplied source/configuration.** `system_rtl876x.c:694–704` conditionally
   copies `TIMER_MAX_NUMBER` and `TIMER_TASK_STACK_SIZE` macros into OTP.
   `otp.h:146` documents a default1024-byte timer task stack. The separate
   `silent_ota/otp_config.h:87–91` example defines32 timers and1024 stack bytes;
   the `ble_peripheral/otp_config.h` reference project has neither override.
   These are reference-project conditions, not current-ring settings. No
   callback dispatcher implementation was found in the supplied public OS/source
   search. A stack-size configuration does not itself prove dispatch context.

3. **SDK User Guide architecture.** Printed page10's OSIF overview explicitly
   permits vendors to supply another RTOS implementation behind OSIF. Section4.4,
   Table4-1 (printed page11), assigns the FreeRTOS software-timer task priority6
   and APP tasks priorities1–4. Printed page12 says FreeRTOS supplies the timer
   and idle tasks and that scheduling is preemptive. These statements describe
   the SDK's intended architecture. They do not expose the implementation that
   invokes this ring callback. See [exact excerpts](sdk-timer-excerpts.txt).

The existing ring evidence is narrower: registration at `0x83b19c` passes
`(&handle20dbbc, callback83afe7, 500, periodic1)` to wrapper `0x829c90`, only when
the handle is empty. The saved wrapper proof supplies the six create arguments
and start/restart mapping, with those OS boundaries modeled. Neither receipt
executes a timer callback dispatcher. This review did not repeat either fixture.

The decisive missing fact is current-ring conformance at the timer callback
dispatch boundary: task/context identity and any OSIF backend/patch behavior.
Public declarations plus SDK task architecture cannot prove that boundary.
Existing CLOCK-only evidence in `UPTIME-BINDINGS.md` specifically records
`UseAliOS` bit0 at `0x20037d` as0 and `os_tick_rate_HZ` as100 on the current unit.
That is narrow supporting configuration evidence, not a measured timer-dispatch
context or a generic "FreeRTOS flag"; no new capture was performed here.
Even conformance to the documented FreeRTOS model would mean a higher-priority
timer task can preempt APP; an APP-only single-owner display sender would still
need explicit producer handoff/arbitration. No driver, queue, timeout, callback
hook, or canonical build change is proposed from this source-only result.

[evidence.json](evidence.json) pins every reviewed source/document and prior
receipt. SDK User Guide SHA-256:
`f193cc7a78b35f52fe88e6cd784444d8d59e460a039153de87377e0eae506832`.
The guide text was extracted locally with `pdftotext -layout`; only its OSIF and
task sections were read for this question. No web/live/device action, native
Bluetooth/auth/lifecycle investigation, ROM body analysis, or canonical edit.
`proved_callback_context_on_ring=false`, `flash_ready=false`.
