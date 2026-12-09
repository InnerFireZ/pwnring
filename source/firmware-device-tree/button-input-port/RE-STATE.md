# Ordinary physical button input — bounded gap checkpoint

Current R11C_1304 candidate only. Source is preserved stock17 application SHA256
`2d0f480efde36a17bdd1896020fff2a4f2b3105da72077b1d0b9664a29aaf1c2`.
These are future stock17-candidate call sites, not patches for the currently
running stock12 or any older variant. No device call or production edit occurred.

## Concrete integration correction

**Hooking standalone release83b470 alone would miss the actual GPIO release.**
GPIO input routine83b53c samples40001050 bit9 and clears the stock down byte
**inline at83b5a8** on its LOW branch. Its HIGH branch calls press83b514 at83b588.
Therefore ordinary cancel/repeat bookkeeping needs the real LOW path covered,
while preserving that stock byte clear and the surrounding GPIO operations.

| Source point | Exact proven behavior |
| --- | --- |
|83b588 →83b514|GPIO bit9 HIGH invokes the ordinary press routine|
|83b52a/83b52c|After eligibility queries83ae18==1 and83ae62==0, store type1/down1|
|83b536 →829c90|Accepted press requests callback83b49b after250ms, nonperiodic|
|83b5a8|Actual GPIO LOW clears208594 inline; counter/type remain for stock poll|
|83b474|Standalone release also clears208594, but is not the GPIO LOW instruction|
|83b4f8 →83b1a8|Ordinary short event, cause0f or11 according to stock screen query|
|83b4dc →838aca|Ordinary hold at counter7/cause12 and19/cause13; R1/R2 zero|
|83b506 →838aca|Other-release stock action/cause11; preserve it, not a custom hold|

State is at20858c+8/9/10: down208594, type208595, byte counter208596. The accepted
press does not reset the counter and stores no timestamp. Existing9-case
`runtime-port/physical-start-checks.json` already proves release/repress before
the intervening poll can retain that count. No new reproduction was performed.
Consequently count7 is neither a genuine elapsed duration nor a new press start.
The ordinary poll's timer rearm, threshold behavior and final byte cleanup must
remain stock; do not reset its counter to simplify the custom adapter.

## One exact remaining gap

The required timestamp capture is at **accepted DOWN**, after eligibility and
before its timer request, using the separately qualified OS millisecond domain.
It must survive until the matching short/hold event and be invalidated on the
actual LOW path. Repeated HIGH callbacks must not be assumed to mean a new DOWN.
Hold callback time, counter multiplied by250, and zero are not substitutes.

This chunk does **not** establish the GPIO routine's IRQ registration/exception
context, actual interrupt delivery, or whether the forthcoming OS millisecond API
is callable in that producer context. Those facts and the qualified clock are
required before an adapter can be honestly implemented. No adapter, timestamp
stub, guessed source token or replacement BL was emitted. Existing button/owner
interfaces remain untouched; no pairing/authentication/lifecycle analysis or
blocked-task workaround was attempted.

The native-site checker verified ten exact branch/store sites and the pin/state
literals from the pinned original. `button-sites.json` records raw bytes, targets,
the prior receipt hash and explicit gaps; `button-sites-disassembly.txt` preserves
the bounded instruction evidence. Existing passed native cases were not rerun.
Shared targets83b1a8/838aca and timer helper829c90 must stay unchanged; any later
integration belongs at the specific ordinary physical call sites above.

`flash_ready=false`. Source/context/clock proof remains required; physical button
behavior and scheduler timing have not been tested on hardware by this worker.

## System IRQ context now established offline

Root's check_irq_vector.py pins the same original and executes actual vector
installer847104 with VTOR alreadyRAM200000. Its literal8471b0 selects the
58-word application vector table8464c8; System slot16 at846508 contains830869.
Two native cases check all58slots, both default-retention branches, source bytes,
neighbor redzones, saved registers and stack. Only memcpy/logging are substituted.
SDK startup_rtl876x.s corroborates index16 as System_Handler. Actual830868 calls
fifth members of registered tables; table845e80+10hex is83b5ed, whose tailbranch
83b5ec->83b5ce reaches83b53c via83b5e4. Thus ordinary GPIO capture runs in an IRQ,
not normal APP context. irq-vector-checks.json records hashes and substitutions.

Physical IRQ delivery, pre-scheduler clock legality and timer callback context
remain distinct. This closes the prior IRQ-registration/context unknown only.
No input adapter or firmware change is implied by this fixture.
