# Ordinary display submission and restoration

`runtime_display` is already bound in the preferred stock17 source. Its wrapper
rejects a null frame or length other than 16, then calls void native entry 83af73.
The older `runtime-port/PLACEMENT.md` statement that it is unbound is stale; its
physical-completion and ownership limitations remain. No canonical source changed.

## Return contract and new proof

The wrapper copies 16 bytes into a stack buffer, prefixes `55 aa`, and applies the
already-tested orientation transform. Native sender 83b39c polls mask 0x20 before
a 16-byte batch, before the two-byte tail and after that tail. It then returns.
There is no controller response read in this path.

Real supplied SDK declarations match the addresses and flags: UART0 is 40012000;
LSR is +14; RB_THR is +24. `rtl876x_uart.h:195–200` defines 0x20 as transmitter
FIFO/holding-register empty, 0x40 as FIFO **and shift-register** empty, and 0x400 as
TX waveform-done status. The FIFO holds 16 bytes. `rtl876x_uart.c:255` documents
`UART_SendData` as FIFO writes; the ordinary flag helper reads LSR.

`check_contract.py` compiles real vendor headers for M0+/Thumb and executes two
new discriminating cases on the existing pinned native component:

1. It writes all 18 bytes and returns with only 0x20 supplied. Shift-empty 0x40 is
   never supplied.
2. It writes all 18 bytes, then receives only 0x40 on the final poll. It keeps
   looping until the fixture's instruction budget ends.

Return therefore supports **local FIFO submission/drain**, conditional on the
documented status behaving as modeled. It does not establish serial-bit
completion, controller packet acceptance, visible glyph/color/brightness or
physical restoration. The call has no timeout and can block indefinitely. A
wrapper cannot manufacture controller success or bounded failure from that void
call. No live invocation of this unbounded path was made or requested.

## Ownership and restoration gate

Existing `check_native_transport.py:frame_interleave` compares actual stock 83afe6
refreshes with and without an intervening custom frame. Subsequent stock frames
and stock page-state bytes match. A custom send does not acquire a native display
lease; ordinary refresh can overwrite it.

83afe6 updates counters and branches through charging/page behavior. It is not
qualified as an immediate, side-effect-free restore API. Brightness-timer behavior
is modeled, not a completion callback. Generic SDK QSPI LCD support does not
qualify this UART-based external controller.

Existing source exports provide only partial cancellation boundaries:

- Before `runtime_stock_single` forwards to 83b1a9, source cancellation can cover
  that particular physical action.
- The same applies before `runtime_stock_hold` forwards to 838acb.
- The custom execution indicator can cancel before its own source-owned render.

These do not cover every native tap/page/charging redraw or normal refresh. No
complete ordinary display-change publisher is established by the reviewed local
exports/tests. An unseen native redraw can make a cached accepted app frame stale;
replaying it cannot be called restoration of the current normal model.
Invalidation before every APP message would also cancel valid BLE renewals.

A source coordinator can distinguish rejected, pending and **submitted** results
correlated with its placement token. Success from a submit helper can mean only
that a valid frame reached and returned from the existing sender. It must not
emit DISPLAY_CONFIRMED or a physical-complete event. The current indicator's
return 1 has only that weaker meaning.

**Placement integration/activation remains gated** on a genuine arbitration or
invalidation boundary covering competing native writers and a qualified current-
model render path. Source-level lease release and physical restore are separate.
Controller confirmation and bounded submission are also unproved. Pure
coordinator fixtures cannot establish those native properties.

## Bounded submission feasibility from supplied source

There is no demonstrated drop-in bounded replacement. `UART_SendData` returns
void and writes the requested count to RB_THR without capacity checks, buffering
or a whole-frame acceptance result. `UART_GetTxFIFODataLen` reports occupancy;
one empty check cannot atomically fit the 18-byte display packet into a 16-byte
FIFO. Returning after a timed-out prefix leaves a partial packet; retrying the
whole frame needs a controller resynchronization/abort contract not supplied here.

The supplied `src/sample/io_sample/UART/GDMA/io_uart.c:131–167` shows a persistent
buffer, fixed DMA channel, UART handshake and transfer interrupt. This supplies a
generic asynchronous transfer mechanism, not ownership of the ring's UART0,
DMA channel or competing stock FIFO writers. Its UART initialization changes
clock/pin/DMA configuration. DMA transfer completion is not a display-controller
acknowledgment. It cannot safely be transplanted as the current display port.

An honest future bounded driver needs one qualified writer arbiter covering stock
and custom frames, owned persistent full-frame storage/queue, qualified UART/DMA
or interrupt resources, and a specified partial-transmission failure/resync
policy. None is established for the current ring by these ordinary SDK examples.
Do not wrap a guessed polling timeout around the void native sender or add an
independent FIFO/DMA writer beside it.

Run only the focused check:

```
/usr/bin/python3.13 analysis/r11c-1304-stock/display-transport-port/display-contract-review/check_contract.py
```

`checks.json` pins component/vendor sources and labels substitutions: existing
zero/copy/brightness boundaries plus modeled peripheral flags. No device calls,
firmware artifact, packing rerun, canonical source edits or release approval.
`flash_ready=false`.
