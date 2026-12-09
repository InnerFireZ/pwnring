# Bounded CLOCK-only provider decision

`check_clock_contract.py` reproduces the decision from the exact current-ring
stock17 reference and already saved SDK. `clock-contract-gap.json` pins functions,
SDK files, checker and the unchanged e72c4245… production object. No new device
call, ROM capture, lifecycle/auth analysis or provider implementation occurs.

Three existing options were checked; none supplies the missing contract:

1. Public SDK os_sys_time_get/os_sys_tick_get return uint64_t since scheduler
   start. Time is documented as milliseconds; tick units depend on scheduler
   configuration (the10ms value is an example). Prior13163/13181 import leads do
   not have exact current-unit symbol/entry/ABI/unit qualification and were not
   rescanned/called. Generic SDK names alone cannot select those addresses.
2. Native8279f2 is a wall-clock seconds getter. Actual native setter8279e4 writes
   mutable base2089a8 before the observed8278ac rebase boundary; native getter
   adds that base plus209a68 to divided counter delta. Six saved-code cases show
   backward wall correction101→51, subsecond precision discarded, and a separate
   seconds offset changing output. Rebase body and peripheral counter inputs are
   explicitly modeled; no hardware/reset behavior is inferred. This seconds API
   cannot stand in for the runtime's monotonic, subsecond tick contract.
3. Raw40000130 reads the RTC CNT register. The saved SDK represents the register
   as uint32_t but explicitly describes24-bit counter start/reset controls and
   exposes configurable prescaling and counter reset. These SDK descriptions do
   not establish this ring's physical width, prescaler, stop/reset lifetime or
   source-transition behavior. A hypothetical24-bit wrap gives delta32ticks while
   unqualified uint32 subtraction gives4278190112ticks; the receipt quantifies
   the resulting error at both supported rates. Neither masking nor extending a
   counter may be selected until the actual width/reset contract is established.

The missing evidence is narrowly defined: an exact current-unit monotonic API
entry with width/units and scheduler/low-power lifetime, or the exact current RTC
width/prescaler/reset/source-transition contract. Physical press-start timestamps
must share that qualified domain before asynchronous delivery. Nominal20ms timer
callbacks cannot synthesize elapsed time because delivery delay/loss is not time.

No passing synthetic clock is introduced. runtime_ticks remains one of the three
unresolved symbols; unchanged source/object means existing FINAL gates need no
repeat merely for this rejection receipt. `flash_ready=false`.
