# Independent public OS CLOCK review

Scope: public SDK scheduler/time declarations, the three already verified current
R11C CLOCK-only captures, and independent arithmetic/ABI checks. No device calls,
production edits or broader ROM/lifecycle/authentication work were performed.
`clock-abi-checks.json` records exact capture/SDK hashes and modeled inputs.

## Qualified by the supplied CLOCK bytes and public declarations

The SDK `inc/os/os_sched.h` declares `uint64_t os_sys_time_get(void)` as
milliseconds since `os_sched_start()` and warns about32-bit overflow. Its separate
`uint64_t os_sys_tick_get(void)` returns system ticks, with an example multiplying
tick differences by `portTICK_PERIOD_MS`. The example's10ms is not a measurement
of this ring's configuration.

The captured public time entry13162 and raw-tick entry13180 use two distinct patch
slots,201580 and201584. A patch callback receives an output `uint64_t*` inR0 and
returns a boolean inR0. Accepted output is loaded intoR0/R1; a declined callback
falls back and its output buffer is ignored. It is not a direct uint64-return
callback ABI. The two slot words were zero in the repeated third capture, which
selects the fallback at that observation, not forever.

The time fallback13850 computes:

```
q = floor(1000 / configHz)
R0 = (kernel_tick32 * q) modulo 2^32
R1 = 0
```

The raw fallback13876 returns `kernel_tick32` inR0 and zero inR1. Both return zero
when bit0 of their shared native guard byte is set. Its address20037d follows the
actual13c10 literal200364 plus19. The Hz word address200484 follows the actual
13c14 literal200464 plus20. The byte/word values and their lifetime were not part
of the third capture; no meaning beyond the observed guard behavior is invented.

The captured kernel getterfcf6 loads through a PC-relative literal at10014, then
reads the base's+0c word. That literal is outside the captured64-byte getter
window. The independent test substitutes the getter result rather than guessing
its pointer or underlying RAM state. Root owns any further bounded CLOCK metadata
qualification; this review requests or performs no new capture.

## Units, quantization and wrap

- A provider using13162 supplies reported milliseconds. Its runtime conversion
  frequency is1000, independently of the kernel Hz and of the unrelated low-clock
  flag selecting32000/32768. Feeding OS milliseconds into the old32768Hz converter
  stretches20ms of reported time to roughly0.61ms.
- A provider using13180 would instead need the verified kernel Hz. Mixing the two
  API units silently changes every interval. The interfaces' identical C return
  types do not make the units interchangeable.
- At a modeled100Hz, the public time changes in10ms steps; at1000Hz, in1ms steps.
  It does not acquire1ms precision merely by reporting milliseconds. A nondivisor
  such as128Hz produces896 reported milliseconds for128 raw ticks under the
  captured integer formula; a value above1000Hz would make the factor zero. These
  are negative/qualification examples, not claimed ring settings. Exact positive
  configuration still needs to be established; SDK example values are insufficient.
- The fallback's high return word is always zero. Declaring it uint64_t does not
  extend its32-bit lifetime. A real patch can return nonzero high bits, and the
  public API preserves them; a32-bit runtime must deliberately take the low word.
- Unsigned32-bit subtraction handles one modular elapsed interval, including raw
  kernel tick wrap and multiplication-induced millisecond wrap. For integerq,
  `(q*new - q*old) modulo2^32` equals `q*(new-old) modulo2^32`. It cannot recover
  elapsed intervals of2^32 milliseconds or more, or distinguish a reset/backward
  change from wrap. The runtime therefore still needs its documented sampling and
  scheduler-lifetime assumptions. Native quantization cannot be reconstructed away.

## Startup and absolute time domain

The services adapter runs before scheduler start. The SDK gives no pre-scheduler
validity promise for the OS time APIs, so registration must avoid reading them at
that phase. A zero result alone is not an error indicator: zero is also a valid
startup or modular-wrap timestamp, and the native guard can force it.

At the first normal APP observation, milliseconds used for runtime intervals must
share the absolute low32 domain of OS-ms event timestamps. The previous core
reseeded `clock.ticks` in `start_runtime` but left `clock.millis` at zero, dropping
all scheduler uptime before that first observation. Merely changing frequency to
1000 would leave that offset error. An MS-aware absolute seed/identity behavior is
needed while retaining the legacy low-clock conversion behavior for its old units.

The runtime owner confirms these three integration corrections are implemented and
focused-tested: no uptime read during registration, supported1000Hz/MS handling,
and first-APP absolute-ms seeding. That source work is not duplicated here, and a
new production provider/object is not claimed from this independent fixture.

## Sleep, reset and remaining limits

Public SDK declarations support the units and scheduler-start epoch. They do not
by themselves specify every deep-sleep mode's tick compensation, guard-byte
ownership, dynamic patch/configuration changes or continuity across scheduler
stop/restart. Repeated snapshot reads do not establish those temporal properties.
The adjacent public `os_sys_tick_increase` declaration alone is not proof that a
particular sleep path invokes compensation. The captured fallback also provides
no separate validity signal to distinguish a guard-induced zero from a real zero.

The bounded native provider can be qualified against the exact captured active
path and real configuration/kernel literals without new debug hardware. Sleep and
reset behavior should retain the SDK-supported assumptions and explicit remaining
limits; modeled counter sequences must not be labeled physical timing proof.
Physical behavior, clock drift and complete firmware activation remain unverified.

## Independent checks and reuse

Run `/usr/bin/python3.13 check_clock_abi.py` from this directory.408checks pass:
actual public dispatch/fallback execution, modular arithmetic, raw-vs-ms units,
quantization examples, native guard behavior, accepted/declined64-bit output patch
ABI, and a compiled Cortex-M0+ uint64 caller/low32 truncation. All calls preserve
R4..R11, SP and a lower stack redzone. Temporary wrapper ELF files are removed.

The actual kernel getter result atfcf6, integer quotient/remainder at3f97a,
configuration/guard values and synthetic patch callbacks are explicit substitutes.
No synthetic callback is installed on the ring. Native getter literal10014 and
underlying state are intentionally not fabricated.

The runtime owner can import `make_clock_cpu()` to get `(cpu, values, counters)`,
map its FINAL compiled provider elsewhere, and use `call(cpu, address)` for the
same ABI checks. `values` controls modeled raw ticks, Hz, guard and patch outcomes;
this API is a test fixture, not a production clock implementation.

`hardware_tested=false`; `flash_ready=false`.

## Fourth-pass update and optional actual-kernel/math mode

Root's verified fourth CLOCK-only receipt
`65a4db222fd16220768c62abb2aaadab5c5e4dccda083b2cbe5998aeaf78d20a`
closes the previously absent metadata: literal10014 is201340, so the kernel tick
word read byfcf6 is20134c; the captured guard byte is0 and the configuration Hz
word is100. Runtime owner independently verified the public OTP layout names
`UseAliOS` bit0 and `os_tick_rate_HZ`. Thus this observed fallback reports time in
10ms increments, withR1 zero. This resolves those fourth-pass metadata gaps, not
the separately stated lifetime/sleep/reset limits.

`make_clock_cpu(native_inputs=...)` now optionally executes the captured three
instructions atfcf6 and actual integer division code, retaining the original
modeled default and its408checks. Supply explicit address-to-`{data,sha256}` records
for10014/4,20037d/1,200484/4,3f97a/64 and3f9d0/64. The helper
`load_native_clock_capture(*directories)` loads verified CLOCK-only receipts with
matching unit identity and equal overlapping/prior guard bytes; it can merge the
fourth metadata with a separately verified division-tail capture. Base clock code,
including the exactfcf6/64 sample, is separately pinned to the third receipt.

The extra tail is mandatory:1000/100 branches beyond the first64-byte arithmetic
sample to3f9dc. Missing tail or uncaptured code/data raises an error. Native mode
never silently returns the modeled quotient or getter result. `call()` writes
only the synthetic raw tick value at the captured kernel base+0c; it does not
rewrite captured UseAliOS/Hz/clock patch-slot metadata. Normal synthetic call
stack/register initialization remains part of the emulator fixture. Caller-owned
FINAL wrapper code may be mapped separately and invoked through the same API.

Run `check_clock_abi.py --native-capture FOURTH_DIRECTORY TAIL_DIRECTORY` to run
the unchanged408reference checks followed by90native API calls and three missing/
unpinned-input refusals. The native receipt records whether the real getter and
arithmetic instructions ran and whether clock metadata was preserved. Until a
complete pinned tail is supplied this command deliberately refuses native mode;
it does not manufacture a native passing receipt.
