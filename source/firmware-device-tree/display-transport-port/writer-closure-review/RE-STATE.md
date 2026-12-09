# Common packet boundary and five additional display-control functions

Current stock17 only, SHA256
`2d0f480efde36a17bdd1896020fff2a4f2b3105da72077b1d0b9664a29aaf1c2`.
VA=file offset+825fb0. Supplied bytes, Capstone and isolated Unicorn only; no
driver, canonical edit, actual peripheral/ROM call, native Bluetooth/auth/lifecycle
workflow, new image or release approval. `flash_ready=false`.

## Exact observed packet graph

Entry **and interior** reference inventory establishes this observed path:

```
838a1e queued formatter ─┐
                       ├→83af72→83b3f6→83b39c→UART0 FIFO
83b17e periodic refresh ┘
```

The only external branch into83b3f6..83b456 is83af76→83b3f6; the only external
branch into83b39c..83b3f6 is83b44e→83b39c. No fixed address word at any byte
alignment in the supplied package, ADR candidate, or additional interior branch
targets these three code spans. Branch/ADR decoding is limited to payload
halfwords. This closes those observed constant/direct ingress forms, not every
computed call or external writer.

At **83b39c entry**, the known producer supplies UART0 base40012000, a complete
18-byte packet pointer and count18. Prefix55aa, payload copy and orientation are
already applied by83b3f6. This is an exact common **wire-packet arbitration
candidate for the observed graph**. Any deferred implementation must copy before
the packet wrapper returns, because the packet is stack-owned.83b3f6 is the
corresponding payload/format boundary before that transformation.

Neither point alone proves sole ownership. Existing generic UART_SendData83a2fe
is a separate raw FIFO writer with no observed entry callers/pointers in the
prior inventory; inherited IRQ/DMA or computed writers remain unqualified. Native
caller status/pacing, timer side effects and all resource transitions must also
be preserved. No arbiter implementation or physical completion follows here.

## Five new functions

| Exact body, end exclusive | Established role | Packet effect / remaining caller |
|---|---|---|
|83adf8..83ae0a|Stores orientation byte20dbc5 and pointer20dbc8; invokes opaque helper82c7c2 with17|No direct packet; callers83aeb0 and constructor83b2b6|
|83ae2a..83ae5c|Clamps brightness level1..5; table-selects20dbc3/on and20dbc4/off, stores level20dbc2|RAM settings only; callers83aea0 and constructor83b2b0|
|83afc4..83afe6|Clears refresh-mode bytes20dbb5/6 and stops timer handle20dbbc; optional mode-stop boundary|No packet/blank output; callers82b4c2 and83b00e|
|83b2d4..83b2fa|Sets pads8/33 to software mode with power-on/pull-up/output-disabled arguments|Indirect callback word845e70; no UART writes|
|83b2fa..83b320|Restores pads8/33 to pinmux mode; TX pull-none/RX pull-up, output disabled|Indirect callback word845e74; no UART writes|

The pad enum interpretation is compiled against the actual supplied M0+ vendor
header. Prior initialized pinmux selectors35/36 are SDK UART0_TX/UART0_RX on those
same pins. These callbacks therefore alter UART pin resources, not another packet
format. Their names above do **not** assert controller power-off/on or visible
display behavior.

The preserved845e6c table begins with initializer83b32b and the two pad callbacks.
Existing83b320 passes that table to application helper8307b4. Its storage/indirect
dispatch/context is unexamined. Those pad callbacks cannot be assumed startup-
only or automatically governed by a UART TX busy/quarantine flag.

The logical setters also have configuration caller83ae8e (sites83aea0/83aeb0),
not merely constructor calls. Its origin/context remains unexamined. Brightness
and orientation can change the next render model without an immediate packet;
a last-frame cache alone would not observe that model transition. The brightness
setter reuses its pushed registers as lookup workspace: R0 is not an input echo
or a physical-success result. No new return-status contract is invented.

## Focused verification and exact remaining gate

`check_writers.py` passes three discriminating groups: entry/interior references
and five complete byte-pinned bodies; eight logical-setting cases; two refresh-
stop and two pad-call cases. It also compiles the documented pad enum contract.
The new function tests preserve saved registers/SP and memory guards. All pad,
mode-stop, timer-stop and notification callees are recorded/modeled; their bodies
and peripherals are not executed. The earlier common/FIFO fixture suite is not
rerun.

```
/usr/bin/python3.13 analysis/r11c-1304-stock/display-transport-port/writer-closure-review/check_writers.py
```

There is no newly discovered whole-frame/raw packet writer among these five
functions. The new ownership fact is that an all-native design must coordinate
**packet ingress plus pad-mode/configuration transitions**, as well as the earlier
DLPS register-save/restore paths. Intercepting83af72 alone would miss those
resource changes. A common packet point is supported; an all-native resource
owner is not yet qualified.

Precise remaining ingress:8307b4's handling/dispatch of the operations table;
83ae8e's two configuration calls; external refresh-stop caller82b4c2; inherited
UART IRQ/DMA resources and computed writers. Caller bodies outside display scope
were not followed. The independent SDK timer-task model does not establish actual
ring backend conformance or merge the named task and timer producers into one
serialized owner. No guessed timeout, IRQ claim, recovery policy or driver follows
from this bounded evidence.
