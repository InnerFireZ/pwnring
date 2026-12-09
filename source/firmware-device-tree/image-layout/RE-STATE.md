# CURRENT —23-site64e offline packing, no release approval

Root-approved menu3-site +manual-heart1-site batch integrated. Planner23records/
15BL explicitly checks native non-BL ADD/UXTB and LDRB/CMP pairs. Exact object
64e090b5…898c02b strictly links to bf578f45…d744db; stable offline snapshot
offline-candidates/menu-heart-64e090b5.elf is outside runtime-port artifact guard.
All173flash sections/13419raw/133globalfunctions/27roots+bothstages retained;
1884/1888reclaim used,11536append span ending849edc,292B actual headroom.
Seven packing suites pass incl31newbatch rejects; synthetic prototype22rejects/
4redirected suites pass. Pure147244B package verifies in memory; noOTAasset/write.
Frozen19-site8d7c pipeline/evidence archived underhistory/8d7c-19-site; its live
historical entrypoints remain runnable and reject actual missing symbols.
Current linker negative pins olddec9 so preferred-source promotion is safe.
See MENU-HEART-PACKING.md and menu-heart-candidate-placement.json/.map.
New packed-boot/assembled-address witnesses are separate follow-ups, not inferred
fromoldELF. Notify publisher/pair completion remainuninstalled; hardwareunverified.
flash_ready=false. Earlier checkpoint below is historical.

---

# Previous19-site combined four-range placement

Root approved additional original-HID retirement range845a00..845e2c and invalid
service return stub83a9643eb51549->ff207047. Production linker/validator/planner/
assembler now enforce the four fixed byte-pinned ranges plus mandatory stubs.
Current planner19records/12BL retains all5button hooks. Exact combined object
8d7c3ea8…927920 strictly links to ELF5c7dc7ff…6145bc5 with0undefined,24roots/both
staging and all170flash sections/13361raw bytes retained. Actual map:1884/1888
reclaim occupied,11480append span,348B append headroom. Queue600@20e87c unchanged.

All6affected packing suites pass, incl24new-range/typed-merge rejects and4serializer
fixtures/33corruption rejects. Exact real package verifies in memory; noOTAfile,
asset/approvedhash/production selection. Historical3-range dec9 test still runs
through frozen trajectory-820-only.ld; its524B headroom/2missingports are distinct.
Actual RO compiler merge data is separated/strictly typed; no writable/execute/
alignment/Thumb/CRC/diff guards were relaxed. See LEGACY-HID-PACKING.md and
legacy-hid-candidate-placement.json/.map. A validated ELF is retained only in/tmp.
Runtime separately passed10cold custom-keyboard boot cases on exact ELF.
Notify publisher/pairability completion remain uninstalled; hardware unverified.
Menu helper handoff is later than this19patch snapshot and not included yet.
flash_ready=false. Historical notes below are superseded where numbers conflict.

---

# Historical R11C_1304 image layout and packaging

Scope is the current working ring only. Older-ring firmware is deferred, then
offline-only. No firmware has been written and no install is approved.

Exact base: `firmware/original/R11C_1304/RT11C_1.00.17_251215.bin`, SHA256
`2d0f480efde36a17bdd1896020fff2a4f2b3105da72077b1d0b9664a29aaf1c2`.
Installed ring remains stock12; current-unit read-only captures provide separate
ROM provenance. No old-ring code addresses are used by these checks.

## Closed: native OTA admission

Actual stock17 function82e552 accepts info length9, type1/4 and the unsigned test
`(package_bytes-0x2800)<0x21851`; literal82e820 is21851. Inclusive allowed package
range is2800..24050. Nineteen actual-Thumb cases test both boundary sides, unsigned
underflow/overflow, malformed length/type, callbacks, source/neighbor bytes and ABI.
`check_ota_bounds.py` and `ota-bounds-checks.json` preserve the proof.

Native first-block processing82e69a..82e720 strips the80-byte wrapper before
staging. Literal82e824 is84e000. Thus the maximum admitted staged payload is24000
bytes, ending872000. Header load base is826000; copying that complete maximum
payload there would end84a000, reproducing the11828-byte append arithmetic from
this exact source. Actual boot copy/loader behavior is still a separate contract.

## Ready: exact-target metadata finalizer

`metadata.py` pins the exact base/hash, source header, four stock17 version fields
and admitted length/alignment. It updates those fields to1.04.01, both wrapper
lengths, payload length, application CRC and outer byte sum. It preserves native
control0981, field54, opaque wordB0=1041, hardware identity and other header bytes.
No undocumented counter or boot-flag change is introduced.

`check_metadata.py` verifies metadata-only byte differences for stock-sized,
appended and maximum-sized temporary fixtures, plus5 malformed rejections. The
actual Android FirmwareImage parser independently accepts all3 fixtures and
confirms none is approved for installation. Temporary files are removed; they
contain no complete custom runtime and are not delivered as firmware candidates.
The generic CRC polynomial helper is reused; no older target workflow is run.

## Boot handoff checkpoint

Stock17 activation82e75e schedules callback82e50a; that callback calls ROM29c at
82e518 with arguments1,d3. Current-unit v18 read29c/64 matches twice, SHA256
`4bdf255ce56baf577d2ef177655e03bbb2746954f1390005fba8963ef6b0f41e`.
Actual29c savesLR, setsR2=SP, calls129fc, returns. Adjacent2a8 is a memory-copy
routine; an earlier sprintf interpretation was incorrect.129fc has not been read
or executed. No reset/activation was invoked.

Automatic cybersecurity screening stopped the lifecycle worker and its subsequent
offline footprint task. New live reads and those blocked tasks are on hold;
preserve their checkpoint. Unblocked offline metadata/layout/build work can
continue without inventing loader facts or bypassing screening.

## Final package inputs still required

An executable ARMv6-M ELF with zero unresolved symbols; exact allocated sections,
padding/veneers and RAM boundaries; stock byte-qualified hook allowlist; service
capacity5->6 at82d7f6; RAM-init BL826708 and BSS word826730 as described by
runtime-port/BOOT-BINDINGS.md; and complete features/stock-passthrough regressions.
The metadata helper is one packaging step, not evidence of those prerequisites.
The final image diff must preserve everything outside reviewed hooks, datawords,
metadata and allocated payload ranges. No runtime stubs, copied old offsets,
reclaimed header bytes or expanded flash ceiling are approved by this work.

Hardware tools are unavailable by owner constraint; obtaining them is not an
implementation prerequisite. Physical behavior/recovery remains unverified.
`flash_ready=false`.

## Implemented: executable input and actual final-link gate

`validate_elf.py` independently requires ELF32 little-endian ARM ET_EXEC, complete
symbols with zero undefined/common entries, v6-M/Thumb-1 attributes and qualified
instruction mappings, bounded read-only flash sections and explicit load segments,
no dynamic loader/relocation inputs, and the actual600-byte queue at20e87c.
A temporary linked fixture and28 deliberate rejections pass; the current
production ET_REL is correctly rejected. This proves layout constraints only.

`current-ring.ld` and `link_current.py` now perform a real executable link of the
entire selected production object with no stubs, symbol substitution or extra GC.
They explicitly place flash8471cc..84a000 and the queue20e87c, reject extra writable
storage/orphans/undefined symbols, and invoke independent validation before
publishing an ELF. Failed links preserve an existing output. A valid temporary
fixture and9 rejected cases pass (`check_link_current.py`, `link-checks.json`).
Current production SHAe72c424576a4b4de2f0199e140cfe3eb4757d2a7f2ff7d538bde2caaa7ea3293
fails the actual link on runtime_ticks, runtime_notify and sec_port_apply_pairable. No executable production output
or firmware package is created. `final-link-attempt.log` preserves the actual error.

After missing providers and fit are genuinely closed, the concrete command is:

```
/usr/bin/python3.13 analysis/r11c-1304-stock/image-layout/link_current.py \
  analysis/r11c-1304-stock/runtime-port/build/r11c-runtime-production-prep-m0.o \
  analysis/r11c-1304-stock/image-layout/current-runtime.elf
```

A successful ELF link does not approve firmware: exact hook/activation provenance,
final-image diff and metadata checks, feature regressions and honest unverified
physical behavior remain separate. Hardware tooling will never be available by
owner constraint and is not substituted by a synthetic passing fixture.

## Implemented: exact original-byte patch planner

`reviewed_patches.py` verifies8 specific current-stock patch sites:6 Thumb BLs
(boot, APP and four name constructor calls), BSS length5814->64ac and service
capacity5->6. Hook destinations must be named functions starting a decoded instruction in a
Thumb code mapping of appended executable flash; literal-data/mid-instruction
targets are rejected. Every original instruction/dataword is byte-pinned to exact stock17.
`check_reviewed_patches.py` passes8 site checks,6 independently decoded target
branches,18 BL range-boundary cases, a temporary valid ELF fixture and11 rejects.
No patch is written; the planner still labels the activation manifest incomplete.
This is part of assembly, not firmware approval or proof that all feature hooks exist.

## Implemented: pure OTA assembly and verification

`assemble_current.py` accepts one immutable ELF byte snapshot, invokes the existing
ELF/instruction/hook checks, copies appended flash sections, pads withFF to4-byte
alignment, applies only reviewed byte-qualified hooks, finalizes exact-stock17
metadata/CRC and checks every original byte against the reviewed change set.
`verify(image, elf_bytes)` requires exact reproducibility; it does not publish an
artifact, assert a complete activation manifest, or approve installation.

`check_assembly.py` passes4 temporary fixtures including maximum147536-byte package
and odd-sized padding. Actual Android FirmwareImage independently parses all4 plus
correctly resealed negative format fixtures.33 rejection cases cover corrupt
identity/header, original stock, hook, appended code, checksums, truncation/extension,
unsupported original changes with repaired CRC/checksum, and production ET_REL.
No complete production package is created; temporary fixtures are removed.

The Android reviewed-candidate loader is implemented and full-build tested in
app0.7.7/code34, exact installed SHA0435f2c775b031e97ae11b773bbc1a4122705a9a802efcd38db4c16b74d7f759.
It selects exact hardware/source/target/hash with bounded asset reads, keeps
reference images separate, and rejects unknown/ambiguous/corrupt releases.
62 candidate-loading cases pass using approvals only in temporary source copies.
Production RELEASES remains empty and no candidate asset is bundled. Installation
therefore remains unavailable. Receipt: analysis/setup-screen/installation-0.7.7.json.

`release-integration/verify_release.py` now records actual runtime/source hashes,
reproduces linking and exact assembly, and runs the real Android parser. A coherent
fixture and15 negative cases pass, without granting approval. Its source review
identifies registration/producer/physical/source-transition gaps separately from
undefined symbols and flash fit. Missing contract facts remain missing even when
serialization checks pass. Source-only review found no remaining must-fix issue
in the candidate loader/assembler after the earlier patch-target fixes.

## Current-source valid-size admission closed

`check_source_admission.py` pins both preserved stock12 and stock17 originals.
The118-byte admission bodies at stock12 82e162 and stock17 82e552 are identical.
Both reference21851 for the unsigned length admission,84e000 staging, and826000
image base. Twelve isolated native cases execute valid type1/type4 at minimum,
actual stock17 package length and maximum24050; ACK arguments, accepted context,
input bytes, saved registers and stack are checked. Only local context/input RAM
and the ACK receiver are substituted. No flash writer or boot routine executes.

This closes valid-size admission on the actual preserved source-version code;
whole-image validation, installed updater reachability and loader/boot transition
remain distinct. `source-admission-checks.json` records source and checker hashes.
No production package or approval is created; flash_ready=false.
