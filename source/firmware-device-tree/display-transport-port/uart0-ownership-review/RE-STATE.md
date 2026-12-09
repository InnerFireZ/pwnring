# UART0 ownership: two bounded application-only chunks

Current conclusion: no existing application TX-empty tail feeder or whole-frame
queue is identified in the reviewed direct graph. Actual display initialization
disables interrupts, while inherited IRQ/DMA resource ownership and controller
framing tolerance remain unqualified. No replacement driver was implemented.

Current stock17 only, SHA256
`2d0f480efde36a17bdd1896020fff2a4f2b3105da72077b1d0b9664a29aaf1c2`.
VA=file offset+825fb0. Existing exports plus Capstone/isolated Unicorn; no new
decompiler database, device, ROM, authentication or lifecycle investigation.
No canonical edits or driver implementation; `flash_ready=false`.

| Exact body, end exclusive | Role and observed context | TX FIFO ownership |
|---|---|---|
|839660..8396b8|UART clock selector; no observed direct caller/pointer|Clock registers only|
|83a17c..83a19e|Peripheral deinitializer delegating to8393d8; no observed caller/pointer|No queue/IRQ registration in this body|
|83b32a..83b39c|Display UART pin/clock/config initialization; BL83b2be and pointer845e6c|Calls defaults83a264, init83a19e, interrupt config83a2a2; nested bodies deferred|
|846d78..846dce|Register save, BL8468b2; tail branches to shared BX LR846afa|DLPS-style snapshot20d9fc; no FIFO write|
|846dce..846e3e|Register restore, BL84696c|DLPS-style config restore; no FIFO write|

These are five application functions, not five IRQ handlers. Save/restore's exact
sequence matches supplied `rtl876x_io_dlps.c:1134–1188` UART0 DLPS enter/exit.
Their caller execution context is not independently established. The
deinitializer's clock helper was not followed.

## Three discriminating checks

`check_map.py` passes:

1. Source/function byte pins and complete exact UART0 base-word inventory:
   four words8396e0/83a3b4/83b468/846e58, eight PC-load consumers in `map.json`.
   Consumer83b44c is the already-reviewed packet emitter, not a sixth new target.
2. Application vector slots27/28 (SDK UART1/UART0) both contain default838b4d.
   Existing actual vector-installer evidence checks all58 slots and preserves a
   preexisting nondefault vector. The application table therefore cannot establish
   exclusive UART0 IRQ ownership or the installed handler. Its unchanged tests
   are reused, not rerun; no opaque handler is followed.
3. Two new native register-save/restore cases preserve SP/saved registers and
   verify neither writes UART RB_THR40012024. The flat peripheral model does not
   emulate actual DLAB banking, power state or interrupt delivery.

Initializer83b32a passes mask80/state0 to83a2a2; supplied SDK calls this
UART_INT_RX_IDLE, not TX-empty. Nested defaults/init still determine initial
interrupt/DMA state, so the outer call alone cannot prove TX-empty disabled.

No whole-frame queue or TX-empty tail feeder was found in these five bodies.
This is not global absence proof: computed UART aliases, indirect callers and
preserved opaque vector owners remain outside this exact-literal inventory.

Concrete next application targets, from actual calls:83a264(UART_StructInit),
83a19e(UART_Init),83a2a2(UART_INTConfig). They can discriminate whether this
initializer establishes a transmit interrupt/DMA path. Even a disabled TX path
would not establish inherited vector/all-writer ownership or controller inter-
byte tolerance. Those gaps cannot be replaced by an assumed20ms APP pump.

Run:

```
/usr/bin/python3.13 analysis/r11c-1304-stock/display-transport-port/uart0-ownership-review/check_map.py
```

`map.json` and `five-functions.txt` retain exact instructions, references, hashes
and model boundaries. Runtime worker owns overall pump-feasibility summary;
this worker owns this new function map.

## Second chunk: four actual initialization helpers

Fresh direct-call evidence above justified this next bounded chunk. It reviews
four application functions, with exact bytes and complete disassembly saved in
`init-checks.json` and `four-init-functions.txt`:

| Body, end exclusive | Role | All observed direct callers / entry pointers |
|---|---|---|
|83a19e..83a264|UART_Init|83b38a / none|
|83a264..83a292|UART_StructInit|83b36c / none|
|83a2a2..83a2fe|UART_INTConfig|83b394 / none|
|83a2fe..83a312|UART_SendData|none / none|

Three discriminating checks pass:

1. The real vendor UART struct compiles for M0+/Thumb: 28 bytes, DMA/TX-DMA/
   RX-DMA fields at offsets20/22/24. Exact function/word/direct-branch inventory
   matches the table. The IRQ helper only changes peripheral register bits; it
   has no handler registration, packet buffer or queue operation.
2. Two **actual outer initializer** cases execute all three nested UART helpers.
   The peripheral model distinguishes DLH baud-divisor banking from IER using the
   actual LCR.DLAB bit. Both cases finish with IER=0, so this configured path
   enables neither TX-empty nor other UART interrupts. The actual config sets
   global DMA mode8, but TX-DMA and RX-DMA requests remain0. Crucially, MISCR is
   unchanged for both initial0 andffffffff: defaults do not explicitly clear an
   inherited DMA request configuration. Thus global DMA mode does not prove a
   configured channel, reset state, harmless previous owner or active feeder.
3. Two TX-empty enable/disable helper cases modify only the IER bit as expected;
   they install no handler. The adjacent generic writer emits18 bytes directly
   to RB_THR with zero status reads and no queue/completion check. It has no
   observed application caller or stored entry pointer; it is not an established
   stock whole-frame transport.

The only substituted application calls in outer-init tests are pin/pad/peripheral
clock setup, kept opaque. No ROM helper or IRQ owner executes. Real DLAB hardware,
clock/reset state, interrupt delivery and DMA arbitration remain untested.

Run the new focused check:

```
/usr/bin/python3.13 analysis/r11c-1304-stock/display-transport-port/uart0-ownership-review/check_init.py
```

## Exact remaining contract

The reviewed local source supplies register primitives and a blocking packet
sender, rather than a reusable owned asynchronous frame queue. The application
vector/default rules do not authorize replacing an inherited UART0 interrupt
handler, and the init/DLPS paths do not establish DMA-channel/power ownership.
Computed/indirect peripheral aliases are not globally disproved by the exact-
literal inventory. No concrete unread TX-queue edge appears in the reviewed
direct graph; following an opaque inherited handler or new device probe is
outside this task.

Safe bounded replacement still needs an all-writer UART0 arbiter, a qualified
interrupt/DMA and power-state contract, persistent full-frame ownership, and the
external controller's inter-byte-gap plus partial-frame abort/resynchronization
policy. None follows from TX FIFO size, interrupt availability or a20ms APP tick.
There is no evidence-backed existing tail path to reuse without those contracts.
Runtime worker received both maps for its overall feasibility summary.
