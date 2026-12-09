# Legacy HID retirement: independent cold initialization

The exact current stock17 initializer can omit the old HID registration while
preserving the other observed service initialization paths in this offline
fixture. This is one bounded retirement proof, not a production patch or complete
activation proof. The separate table/reference contract belongs to the transport
worker and must also pass root review before packaging may enable retirement.

## Run and result

```
/usr/bin/python3.13 analysis/r11c-1304-stock/legacy-hid-retirement/check_cold_init.py
```

Passed **12 cold initialization comparisons, 60 cold legacy-sender refusals, and
3 modified-original rejections**. The comparisons use two dirty RAM fills,
requested capacities5/6, optional built-in modes0/1, and each of the four retained
ordinary registration failures. The original SHA256 is
`2d0f480efde36a17bdd1896020fff2a4f2b3105da72077b1d0b9664a29aaf1c2`.

Only emulator memory receives the proposed retained registration-entry change:
`83a964:3eb51549 -> ff207047` (return255). The original caller BL82d822 and
STRB82d826 remain intact, so the old ID at209beb becomes255. The candidate table
span845a00..845e2c is poisoned, and any read or execution there fails the fixture.
The entry is also called independently after initialization: it returns255,
preserves saved registers/SP, and leaves registry state untouched.

## Established within the fixture

Actual stock BSS/data/overlay initialization begins from dirty RAM and clears
both old subscription bytes20db9a/20db9b. Actual82d7f4 initialization executes the
four retained registration wrappers in their existing order. Existing pinned
current public native server initialization/registration executes behind the
stock wrappers; only selectors3100,3102,3104 are permitted. Their actual output
IDs remain0,1,2,3 in successful cases. A failed ordinary registration remains255
and subsequent retained IDs follow the native count. The removed service makes
no registry record; retained record prefixes are byte-identical.

Actual native capacity allocation requests stay identical:140/168 bytes for
capacity5/6 with optional built-ins disabled,196/224 with that mode enabled.
The optional built-in initializer body is modeled, so these cases establish the
capacity arithmetic/allocation call and comparison, not actual built-in record
installation. All original application globals are byte-identical between the
two paths except the intended legacy ID and omitted legacy callback20dba0..a4.
This includes the original UART/OTA/display/button/private-tail regions under the
stated opaque-helper boundaries. Heap redzones above20ec00 remain unchanged.
The actual general callback slot2077ac remains82d065 in both paths.

A separate compiled existing `stock17_gatt_register.c` wrapper registers a clearly
labeled temporary308-byte descriptor fixture after each path. At capacity6 its
native returned ID shifts5 ->4 and remains accepted. At capacity5 without
built-ins, the baseline is full while retirement permits the new record. The
legacy ID stays255 and cannot alias that shifted ID. This executes the real
registration boundary, not the entire keyboard-runtime initialization; existing
FINAL runtime checks retain responsibility for the real keyboard descriptor/state.

All five retained legacy sender entries829cec/829d22/829d4c/829d9a/829dc4 execute
with actual cold subscription flags. None reaches native send83c0d2. This is a
cold-state guarantee; installing no old service/callback and preventing a later
source from enabling those flags also depends on the separate reference contract.

Actual terminal initializer82e048 executes, with its subhelper82e4f8 substituted.
Its original return value propagates through82d7f4. Callee-saved registers, stack,
and stack redzones survive every tested call. No poisoned table reads occur.

## Explicit boundaries

The existing fixture substitutes ROM copying/clearing/comparison/logging, allocator
storage, platform readiness, optional built-in initialization, stock feature and
auxiliary-profile helper bodies, final initializer subhelper82e4f8, and arithmetic
attribute counting. The auxiliary profile's returned ID9 is deliberately modeled
and labeled in JSON; no claim about its actual dynamic ID or side effects follows
from this check. The new registration attributes are temporary synthetic data.
No callbacks, radio, authentication, connection lifecycle or controller activation
execute. No new ROM/device capture, image file or production retirement patch is
created. The JSON pins reused fixture sources and all existing captured inputs.

Unverified: helper internals outside the recorded boundaries, whole-runtime boot,
reference closure, actual hardware behavior, and final placement. `flash_ready=false`.
