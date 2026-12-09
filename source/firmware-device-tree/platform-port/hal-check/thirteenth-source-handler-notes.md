# Thirteenth native source-handler checkpoint

Verified current-unit trace SHA790f8385f7b501fd56408f8e242b1b210509d3e5f7002b355bcd8945f42f2fc5;
15 successful operations, exact repeated guards/code and UART restore ACK0.
The independent pinned verifier and7 corrupt/incomplete capture mutations pass.
Source and APK are archived in stock-code-probe/thirteenth-pass-source/.
No phone action by this worker; no radio binding, firmware image or flash.

## Corrected source branch roles

Native source command132 reaches81d39c via81d34c. Actual code changes global
20775c bits2..3 (maskf3, OR8) and bit1, then calls actual state constructor816154
at81d3e0. The primary gap_msg.h T_GAP_DEV_STATE field ordering identifies these as
advertising state/substate bits. This branch is a device-state producer, not the
previously hypothesized AUTH5 producer. Command134/136 dispatch depends on global
20748c; the pending direct-event branch clears207835 and calls callback207768
with event40 and a temporary two-byte cause wrapper. That is not public AUTH5.
Command167 calls81d428 and182 calls81d408; their bodies remain incomplete here.

Native81dd18 sends source8 to81d9bc at81dd88. Source124 calls81dde4, which reads
source payload+4 cause, compares against literals beyond this capture, then can
look up source payload+0 handle through81f784. On a nonnull result it reads
record+3, setsR1=1 and reaches an incomplete BL at81de16. The capture ends after
that BL's first halfword. No callee address, AUTH completion or identity freshness
is claimed from the incomplete instruction. Read81de18/256 to complete this edge
and capture the next actual source125 target81de20.

Source12c calls81ddc4. That complete body checks byte207740==1 and forwards
payload+2 u16, global207744 u16 and207452 u8 to actual811942. It neither checks
that request result nor supplies an authenticated-instance completion receipt.

## Prepared v14

Exact guards826400/256,4b00/256,2016ac/4 plus81de18/256,81d9bc/256,81be00/256,
all twice. The third code block is the transport worker's measured3104/3108
adapter gap.17 total operations,192 single-byte packet mutations rejected.
APK SHA646cf6108e95bf41a6c5995784fc58303c12643569f158f181797ddb5d857ef5.
Root performs install/capture/verification; this worker performs offline analysis.

Original source-instance validation, CONNECT/AUTH order and producer generation
remain separate open facts. Missing hardware recovery is recorded separately;
no hardware test is claimed and flash_ready=false.
