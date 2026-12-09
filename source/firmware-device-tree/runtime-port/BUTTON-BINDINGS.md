# Current R11C physical source adapters

`stock17_button.c` is implemented and passes25 focused cases on the exact
fully bound integration object recorded in
`input-provider-integration/qualification.json`. It is not selected by
`prepare.py`. The selected production object remains `dec9b89b…435a2`.

The adapters use only the supplied current-stock17 physical code and the
qualified current-unit OS-millisecond clock. They do not infer a start from a
timer callback or from the stock counter. They do not change ownership,
authentication, profile capacity or queue policy.

| Original site | Original bytes | Replacement |
| --- | --- | --- |
|83b5e4, BL83b53c |fff7aaff |pwn_stock17_button_gpio |
|83b536, BL829c90 |eef7abfb |pwn_stock17_button_timer |
|83b4f8, BL83b1a8 |fff756fe |pwn_stock17_button_short |
|83b4dc, BL838aca |fdf7f5fa |pwn_stock17_button_hold |
|83b470..83b478 |9949002008727047 |08b5, BL at83b472 to pwn_stock17_button_release,08bd |

The last replacement is an8-byte `push {r3,lr}`/BL/`pop {r3,pc}` trampoline.
It preserves8-byte stack alignment and the original return path. The adapter
reproduces the original down-byte clear itself and returns0. The conservative
aligned branch/literal scan finds no known entry or interior references; this
is a static reference check, not a general indirect-call completeness proof.

The accepted-DOWN interception occurs after the original eligibility checks and
the actual type/down stores at83b52a/52c, before the unchanged timer request.
Duplicate HIGH preserves the first timestamp. A new origin additionally requires
the observed idle down/type/count bytes all zero. Synthetic dirty idle refuses
capture and forwards the stock request without resetting stock state. The GPIO
wrapper observes the actual inline LOW at83b5a8 and completes only an already
active origin. The standalone release trampoline invalidates that origin.

Root's `button-input-port/irq-vector-checks.json` executes the original vector
copy and establishes the GPIO producer's System-IRQ context. In that context
these adapters only capture bounded private data. No custom queue insertion or
APP wake occurs. The clock read requires a ready private anchor, APP-operational
state, frequency1000, null public-clock patch, UseAliOS0 and Hz100. The focused
fixture executes the captured public wrapper, kernel load and division under
IPSR16 with saved PRIMASK. It refuses pre-APP or changed clock paths. This
qualifies that captured load/arithmetic path, not arbitrary patched clock APIs
or pre-scheduler calls.

The16-byte record is at20eb28..20eb38, inside the existing3024-byte cold-zeroed
private arena. `runtime_anchor_port()` supplies the readiness/alignment gate.
Dirty/unready and unaligned provider regressions preserve every record byte
while forwarding stock behavior. Private use becomes2824 bytes, leaving200;
no additional writable ELF section is allocated. Existing integrated boot
checks still prove the entire arena is cold-zeroed and preserved.

Short and hold adapters require normal, initially unmasked thread context before
calling the existing queue producer. Other contexts forward the original stock
callback. This does not assert the native timer runs on the APP task: queue
production uses the existing saved-mask queue/nonblocking wake contract, while
the APP task remains its consumer. A short callback consumes its completed
origin even on fallback. Causes, elapsed thresholds, current epoch and explicit
validity flags preserve origin and reject early or stale events. Zero timestamps
and modulo32 wrap are tested. Queue rejection forwards stock exactly once.

The focused fixture models GPIO peripheral helpers, timer acceptance,
queue-producer acceptance and stock action bodies. It executes actual native
GPIO/press code, the patched short/hold BL instructions, the release trampoline,
compiled runtime readiness/epoch/IRQ ports and captured clock code. It does not
execute owner/authentication policy or replay a retained-counter sequence.
Actual IRQ delivery, physical timing and timer liveness are hardware-unverified.

Reproduce the integration milestone with
`/usr/bin/python3.13 analysis/r11c-1304-stock/runtime-port/qualify_input_providers.py`.
The script requires the pinned, fully rebuilt dec9 baseline, retains24 roots and
both staging exports, runs the physical/notification/pairable checks and all16
existing FINAL suites, and leaves diagnostics in auto-cleaned `/tmp` space.
The result is an ET_REL candidate, not a firmware image or approval artifact.

The candidate costs13361 raw flash bytes:1242 above dec9, comprising700 button,
514 notification and28 pairable bytes. The bounded helper-inline measurement
saved8 button bytes while keeping the readiness check. Inlining the larger
producer or clock helper increased size and was not selected. The candidate
does not yet fit the approved placement. Notification metadata publishing and
pairable completion are still uninstalled. `flash_ready=false`.
