# Selected stock17 nonradio source bindings

`stock17_nonradio.c` is a separately selected R11C source-ABI object, not an
activated patch or firmware image. It is built only after `prepare.py` pins the
original RT11C_1.00.17_251215 package SHA256 to
`2d0f480efde36a17bdd1896020fff2a4f2b3105da72077b1d0b9664a29aaf1c2`.
It must not be used with the ring's current stock12 or old RT11CR images. The
compile selector is target selection, never installation/release approval.

| Resolved source port | Original Thumb pointer | Proven calling contract |
| --- | --- | --- |
| `runtime_display` |83af73 |R0=frame, R1=16; reject null/wrong length before native call. Actual emitter produces55aa+16-byte payload and preserves caller frame. |
| `runtime_stock_single` |83b1a9 |R0=cause. R1/R2 are caller-scratch, not extra parameters. Actual native prologue/early-return and physical caller prove chain/return. |
| `runtime_stock_hold` |838acb |R0=cause, R1/R2=sign-extended short values. Native code stores their low16 bits and preserves the existing stock record/refresh path. |
| `runtime_stock_gap` |82ced9 |R0=aligned, owned8-byte IO message. Only type0 fallback; security subtypes6..10 are consumed, never passed to stock display/input/autoaccept. |

**Concrete integration correction:** `runtime_event.data` starts at byte19, but
native82ced8 loads a word at message+4. The selected fallback byte-copies the
message to an aligned `uint32_t[2]` on its stack before entering native code. Its
lifetime lasts through the synchronous call. The compiled-M0 unaligned-source
regression failed with the direct pointer and passes with this copy; source bytes
and redzones remain intact. No new RAM/global address is bound by this object.

## Offline proof and callback ownership

`stock17_nonradio_check.py` imports only the existing read-only setup/initialization
helpers, validates the exact package and executes the actual compiled M0 wrappers
against original instructions. Temporary ELF files are isolated ABI harnesses,
not firmware images, and are removed. **45 cases pass**:

-12 actual display/wire/orientation/color/running paths plus4 invalid-frame guards.
-3 actual single prologue/early-return cases;3 actual hold store/copy cases,
  including negative/boundary short arguments and native-record redzones.
-7 actual physical poll cases with only BL83b4f8/83b4dc redirected in synthetic
  emulator memory. Shared function bytes stay untouched;83b506 release remains
  stock and does not become a custom physical trigger. Poll timer arguments and
  release-state clearing remain correct.
-13 APP type0/GAP paths, redirecting only BL82cff4 in synthetic memory; ordinary
  native switch routes remain unchanged and6..10 cannot reach native security
  fallback. Stack output pointers compare by their native GAP-frame offset rather
  than an absolute address changed by the wrapper's frame.
-1 unaligned GAP source and2 invalid/null GAP guards.

All calls check final SP, callee-saved R4..R11 and a lower stack redzone. Actual
shared target code is compared unchanged. Original package files are never patched;
no replacement BL bytes or patch/install artifact is emitted. ROM clear/copy/log,
peripheral submission, single busy query, hold redraw, timer/button actions and
GAP downstream actions are explicit substitutions. Full stock UI action, physical
LCD/LED, task context, total stack headroom, charging and recovery are **not**
qualified by these bounded checks. This follows the existing41-case platform
proof and does not claim that every callee or hardware effect was executed.

Never hook the shared83b1a8/838aca/82ced8 functions themselves: these fallback
wrappers call their original entries and a global replacement would recurse.
Physical producers belong only at the proven physical BL sites; APP/GAP producer
ordering and boot activation remain separate unbound gates. This object installs
no callback and writes no callback-owned RAM word.

## Partial-link ledger

Baseline core+queue:10125 flash bytes. Existing guarded ABI candidates add798.
This selected object adds **112 flash bytes and zero private BSS** after its32
bytes of verified cantunwind-only metadata are discarded by the same reviewed
no-unwind link contract. It is added **once** to the combined link, not counted as
an additional copy of the core/candidates. Selected allocated flash total11095;
nominal remainder733 of11828 before all other actual bindings/alignment/veneers.
Private state2108+queue600=2708/3008; remaining private port capacity300 bytes.
These sums are not a final fit or deployment approval.

`build/r11c-runtime-selected-stock17-m0.o` resolves these four real source-port
symbols, leaving **29** original real ports plus13 deliberately unbound candidate
externs. Baseline and candidate-only comparison objects remain separate and still
have33 real ports unresolved. `release-status.json` records selected hashes,
sections, all45 cases, unresolved names and `selected_by_default=false`.

Independent recovery, APP IO/source epoch correctness, IRQ/timers, controller
pairing completion, HID registration and actual display/charge/button behavior
remain release gates. No approved custom image exists; no live device operation,
full image, OTA package, production source or Android changes were made.
