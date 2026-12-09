# Selected copied GATT send contract

The selected `stock17_gatt.c` is frozen from the transport worker's proved source.
It forwards the exact six-argument send ABI to stock17 wrapper83c0d2/Thumb83c0d3.
The combined proof executes the compiled port, original stock17 wrapper, captured
current ROM4926 dispatcher, current selector3108 adapter and actual native8216a8.
All code pages and traces are hash-pinned to the measured R11C_1304 unit.

The native body validates connection, MTU-3 length, credits and service bounds.
It allocates separate storage, copies caller bytes before submission/return, and
frees that allocation when the lower submission rejects it. Accepted submission
returns1 and decrements native credits; input reuse cannot corrupt the copied
report. This closes the runtime_server_send caller-buffer lifetime and immediate
acceptance contract needed by orbit_keyboard_send. It does not claim remote
delivery, completed key reception, valid CCCD subscription, or service registration.

`stock17_gatt_check.py` reuses the transport worker's actual-instruction fixture
for11 acceptance/rejection/bounds/ownership cases, standalone and against the final
preferred runtime object. Connection validator results, allocator/copy/free,
logging and the lower8113dc acceptance/ownership boundary are explicit substitutes.
Four additional cases now execute real8113dc with its required header headroom22,
including rejection/free/no-credit-consumption; only the next104 enqueue813b50 is
substituted in those cases. The earlier11 cases retain their stated boundary.
Registration is qualified separately below; send acceptance does not prove activation.
UART notification remains separate: the original UART CCCD callback only logs,
and a fresh per-link subscription gate or lower-stack enforcement must be proved
before binding direct notifications.

No new unit compatibility, physical HID completion, firmware image, activation or
flashing is inferred. The current release-status.json records remaining real
ports and the final-object checks; flash_ready=false.

## Registration source contract

`stock17_gatt_register.c` now supplies the registration port through83c008 and the
actual current3102/native820b30 path. Fourteen native cases cover retained308-byte
attributes/three callbacks, immediate/deferred activation, capacity/busy rejection,
temporary allocation cleanup and original general callback preservation. The native
table can append a record even when later activation returns failure. The runtime
therefore records registration_attempted once and never clears/re-registers that
retained table on another call. The added byte uses existing alignment padding;
the ARM state remains2108 bytes. Focused regressions fail before the once-only
guard and pass for both accepted and rejected registration.

The exact stock17 init MOVS R0,#5 at82d7f6 must become#6 (0520->0620) before any
stock service is registered. Native initialization allocates28 bytes per service;
this adds28 bytes of native heap, not private BSS. Optional two built-ins remain
the native initializer's responsibility. Registration result means source-table/
request acceptance; remote service activation is not fabricated. Actual HID use
still requires an authorized connection and its fresh CCCD subscription.
