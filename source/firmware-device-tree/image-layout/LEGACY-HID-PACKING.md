# Historical19-site runtime fits the four fixed ranges

Current23-site checkpoint: [MENU-HEART-PACKING.md](MENU-HEART-PACKING.md).
The figures and selection state below describe the earlier8d7c snapshot.

Exact combined object8d7c3ea8fa6226bea1ad1262493e3f7292c5f82619708637a5ab532903927920
strictly links and independently validates as ELF
5c7dc7ff819098e4233781e1402c2c7791ae49cf15d3e398efd9228736145bc5.
All170 input flash sections/13361 raw bytes,130 global function exports,24
production roots and both staging exports are retained. No undefined substitutes,
additional GC, ICF, source cuts or alignment weakening were used.

| Actual output range | Occupied bytes | Range capacity |
| --- | ---: | ---: |
| 83864a..8386be | 114 | 116 |
| 8386c0..838754 | 148 | 148 |
| 845454..845680 | 556 | 556 |
| 845a00..845e2c | 1066 | 1068 |

Thus1884 of1888 reclaimed bytes are occupied, with four bytes left original.
The append span is11480 bytes, ending849ea4; **348 bytes of actual append
headroom remain**. These numbers come from the strict link map, not raw source
subtraction. Queue RAM remains600 bytes at20e87c. The fourth region contains
unchanged runtime-state, HID polling/LED, keyboard registration/send, HID
registration and upload functions. Existing three-region selections are unchanged.

The final patch planner contains19 records/12 BL replacements: all five physical
button hooks remain, and83a964 additionally becomesff207047 (return255;BX LR).
Original HID callbacks845e2c..845e38, adjacent Battery Service, shared GATT,
UART/updater/display/normal button/charging code and original-byte diff guards are
preserved. The fixed range pin and required disable are from the root-approved
f1da2f81…c2f27 retirement contract. No caller-supplied reclaim range is accepted.

Actual package assembly/independent verification ran entirely in memory. The
147188-byte result passes bounds, metadata lengths, application CRC, outer sum,
all19 exact stock patches, payload sections and whole-original diff checks.
No OTA file, Android asset, approved hash or selected production release was made.
The selected historical production object remainsdec9.

## Strict immutable data handling

The first actual full link exposed compiler-generated merge constants/strings:
combining them into plain `.rodata` inherited flagsMS with entry size0. The
validator correctly refused that ill-typed ELF. The production linker now emits
separate `.rodata.cst16` and `.rodata.str1.1`, preserving plain rodata separately.
Only the exact immutable/non-executable PROGBITS forms are accepted: flagsA|M,
entry16/full16-byte records for the first; flagsA|M|S,entry1/NUL termination for
the second. All other extra flags remain rejected. Bounds, power-of-two/aligned
addresses, load permissions and Thumb-only instruction mapping checks remain.
Ten new negative cases cover write/execute/TLS flags, zero/wrong/partial entries,
unterminated strings and the original ill-typed mixed-rodata form.

## Tested evidence and follow-up ELF

All six affected packing suites pass: ELF validation, strict linker, reviewed
patches, serializer/real Android parser, historical trajectory packing and new
legacy-HID packing. The new suite has24 rejection cases; the serializer retains
four positive temporary packages and33 corruption rejections. Historical dec9
three-range measurement remains runnable using byte-pinned
`trajectory-820-only.ld` (SHA6f27a65b…4cf41), preserving its524B pre-provider
headroom and two genuine missing-port errors. It is not confused with the new
zero-undefined candidate.

`legacy-hid-candidate-placement.json` and `.map` record the actual allocation and
temporary ELF path. The initially handed-off identical ELF remains at
`/tmp/pwnring-packed-8d7c-gxhgt7ao/offline-runtime.elf` for root's review;
subsequent test runs retain another identical owned/tmp snapshot. No executable
is left inside the repository. Reproduce with
`/usr/bin/python3.13 check_legacy_hid_packing.py`.

Runtime's independent `packed-keyboard-boot-checks.json` pins this exact ELF and
passes10 whole cold-runtime/custom-keyboard registration cases. Actual retained
308B attributes/callbacks, dynamic customID4, native retained service prefix,
legacy invalidID/zero flags, dirty fills, repeat/ABI/negative guards and no
pre-scheduler clock read pass under documented helper substitutions. Actual
asynchronous activation and hardware stack readiness remain unproved; this is
not whole-chip boot or radio validation.

Notification source publication and pairability completion are still not
installed. The candidate predates the separate26B menu helper handoff; this
snapshot does not claim that later menu behavior. Hardware/physical feature
validation and complete activation remain gates. No device/flash action occurred;
`flash_ready=false`.
