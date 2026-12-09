# APP connection state: selected stock17 source contract

`stock17_link.c` supplies `runtime_connection` from byte209bde and `runtime_link`
from byte209bdd, pinned to stock17 SHA
`2d0f480efde36a17bdd1896020fff2a4f2b3105da72077b1d0b9664a29aaf1c2`.
The native readiness routine82d322 itself tests209bdd==2; UART82defc reads209bde
as the connection ID. These are APP fields, not native conn0 handle availability.
The getters read stock-owned state and never write those bytes or use them as
private storage. They are source bindings, not current-stock12 patches.

The same selected source implements the void `runtime_disconnect` request port
through original wrapper83c4a6. Native APP helper82d1e4 calls that wrapper with its
current APP connection ID. Actual wrapper execution forwards selector3506/conn/
status-byte pointer to4926. The selected port refuses IDs>=255 and ignores the
native request status because this interface promises a request, not completed
disconnect. Eight boundary/status cases verify that forwarding/guard and unchanged
APP fields. Delivery, completion and future source events remain independently
validated by the lifecycle path; no successful disconnect is fabricated.

Native APP handler82cc4e handles the source message's connection state. For state2,
it writes APP state at82cd28, performs three parameter queries while the APP ID
is still the previous value, then writes the new connection byte at82cda0.
Disconnect clears APP state at82cc80 while retaining the prior ID. The handler
stores its last native state at209bc2 only at82cdba. States1/255 in the bounded
fixture leave the APP state/ID pair unchanged; a numeric native state is therefore
not interchangeable with APP readiness.

The runtime previously required APP-ready2 and the new APP ID before forwarding
the CONNECT message that updates those fields. This rejects the initial connection
when the real getters are used. CONNECT processing now:

1. Verifies the queued event's epoch and native peer without assuming APP fields
   already reflect this event. A foreign peer cannot reach the stock updater.
2. Forwards exactly once to the original stock handler, then validates the updated
   APP state/ID plus native peer/epoch before calling the security connection path.
3. Revalidates after security context sampling before setting connection_valid;
   failed post-sampling validation disconnects the staged security context.

All other consumers still require APP-ready2/current ID. Security prompts6..10
retain their explicit policy/rejection path. Unknown native source-instance
freshness is not repaired or assumed by these read-only getters; the lifecycle
producer still needs that independent contract.

`runtime_test.c` has three focused CONNECT regressions: APP fields pending until
stock forwarding, native peer change during forwarding, and foreign-peer refusal
before forwarding. They run in baseline, real-queue and real-private-queue modes
with ASan/UBSan. `stock17_link_check.py` compares the actual compiled getters and
native readiness routine for all256 byte pairs, then executes four unchanged
native APP transition paths. It records the state-before-ID observation and the
disconnect readiness clear. Controller parameter/peer query values and downstream
stock actions are explicitly substituted. The final preferred object repeats the
same native/getter checks.

Current sizes, object/source hashes and remaining real ports are in
`release-status.json`; `fit-accounting.json` independently records alignment.
No source epochs, actual controller or IRQ contexts, live device behavior, final
image or deployability are inferred. Hardware debug/recovery access is unavailable;
that limits physical validation, not authorized offline implementation/build work.
`flash_ready=false`.
