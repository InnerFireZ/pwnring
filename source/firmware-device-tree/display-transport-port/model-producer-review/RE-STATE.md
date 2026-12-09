# CURRENT — ordinary display mutator and publication map

This chunk identifies concrete native stores and queue operations at which a **new source-owned generation could be maintained**. It does not require the original firmware to have such a counter. The hook set is not yet complete: remaining charging-state/configuration aliases and producer ordering are explicit below. No producer hook, counter allocation, canonical source change, device operation, driver, or image was created. `flash_ready=false`.

Original: current R11C stock17 SHA256 `2d0f480efde36a17bdd1896020fff2a4f2b3105da72077b1d0b9664a29aaf1c2`. Five selected ordinary functions: menu `83b1a8..83b26a`, periodic renderer `83afe6..83b184`, charging setter `828cda..828cf6`, publisher `838aca..838b24`, measurement control `83af84..83afc4`. Known initializer, stop/configuration bytes and consumer behavior are reused from existing reviews. The literal/reference inventory records pointers only; unexamined consumer bodies are not followed. No opaque ROM/OS, native Bluetooth, authentication or lifecycle body was examined.

## Source stores and exact candidate hook sites

| Field | Store PCs | Ordering and meaning established within reviewed bodies |
| --- | --- | --- |
| Current page `20dbc1` | `83b210`, `83b228`, `83b238`, `83b240`, `83b266` | All menu selection paths converge on `83b212`, then `83b218 -> 838aca(cause0f, selected_page, 0)`. Page stores precede publication. Original menu-next/restore values differ from the approved source helpers; the store/convergence sites remain unchanged by those existing patches. |
| Cold current page | `83b2a8` | Previously qualified default initializer. Original value3 is changed to1 by the approved cold-default patch at `83b2a6`. Initialize any new private model state before admitting frames; do not count this as a runtime transition observer. |
| Measurement active `20dbb5` | `83b1ba`; periodic `83b04e`, `83b05e`, `83b086`; control `83af98`; existing stop `83afd8` | This state can cancel an owner without a current-page change. The menu clears active before opaque time/mode queries and publication; measurement control clears active for an unsupported starting page. |
| Latched measurement page `20dbb6` | `83b044`, `83b074`, `83b088`; existing stop `83afda` | Periodic cleanup clears, successful start assigns current page, timeout/readiness cleanup clears. The existing stop path also clears, even though it need not submit a frame. |
| Charging `209aa4.bit0` | `828cec` | `828cda` reads the old byte, replaces only bit0 with inputR0.bit0, stores, then calls opaque notification `82c7c2(R0=12)` at `828cf0`. Other bits are preserved. Notification occurs even if the bit did not change. The store is before notification, so a hook need not wait for a redraw. |

`producer-checks.json` pins these page/stop stores and all five selected bodies. The active transition at `83af98` is within the newly examined measurement-control function; sensor start/stop calls `833dca`/`833db0` remain opaque boundaries. No sensor implementation is followed.

There is an important silent transition: with current/saved page12, a noncharging menu action17 clears active at `83b1ba`, keeps current page12, and publishes the same page. Therefore, observing current-page stores alone misses measurement cancellation. Charging causes the menu to return before these stores, while the periodic charging path reaches the existing active/mode stop stores without submitting a frame. The previous21-case model review provides the latter no-frame proof.

Candidate generation changes should cover changes of current page, measurement session/active/mode, and charging ownership; elapsed counter `20dbb4`, phase `20dbb7`, and changing live values remain refresh data. Comparing old/new field values avoids treating an unchanged flag store as a transition. A session restart may require its own explicit generation even if a numeric page is reused; that is a source policy to review rather than an existing native counter.

## Native queue needs matching parallel metadata

The native pending area remains two6-byte records at `20d82e..20d83a`. Do not enlarge it or reuse the custom600-byte queue/private prefix.

| Native operation | Exact sites | Required corresponding private operation, if source hooks are approved |
| --- | --- | --- |
| Different cause, occupied head | `838ae4` copies6 bytes from head to second slot | Copy the head's captured generation/token with the same logical record; the former second slot is overwritten. |
| New/different cause installs head | `838ae8` cause, `838aea` arg1, `838aec` arg2; `838af2` wake | Install metadata for the source token accompanying this publication before the consumer can see it. |
| Same cause0f coalesces head | `838b14` arg1, `838b16` arg2, then return | Replace the token as well as arguments. There is **no new wakeup** on this path. Do not attach the token only to the OS wake event. |
| Other same-cause merges | `838b1a`, `838b1c`, `838b20` | The generic publisher has additional merge rules for causes3/6/9; these must not be mistaken for an unconditional new-record operation. They are not decoded as display pages. |
| Existing consumer | `838a58` copies12 bytes to stack, clears the12 pending bytes, then dispatches copied records | Capture/clear the parallel metadata in the same protected handoff and carry the captured token to formatter entry. A late global-generation query cannot recover publication provenance. |

The new **actual menu + actual publisher ABA case** starts at page2 with a pending cause0f/page2 record, invokes menu selection5 and then2, and ends at the identical page2 and identical12 native queue bytes. Native stores record5 then2; only the original enqueue wakes the APP task. This establishes the need for publication/session metadata using real native mutation/coalescing, rather than only a hypothetical RAM mutation. A final page2 query cannot distinguish the first session from the later page2 session.

Two parallel32-bit stamps would require at least8 bytes plus a local consumer copy, but are only a lower bound: configuration/source validity and synchronization may require more. No RAM range is allocated or claimed to fit. Metadata must come from the producer's captured token, not an unsynchronized generation lookup at `838aca` after the producer may have been preempted. Each slot copy/coalesce and consumer transfer must be serialized with its metadata. The native `memcpy`, `memset`, field stores and wake sequence are **not proved atomic** by this fixture.

## Configuration revision sites already qualified

- Orientation setter `83adf8`: `83adfc` writes `20dbc5`; `83ae00` writes glyph pointer `20dbc8`; notification follows at `83ae04`. Both stores belong to one coherent configuration change.
- Brightness setter `83ae2a`: `83ae4e`, `83ae52`, `83ae58` write level/on/off at `20dbc2/3/4`. A revision must cover the entire update, not just its final store; the earlier split-read witness demonstrates why.
- Configuration application `83ae8e` calls the first opaque setter at `83ae9a`, brightness at `83aea0`, and orientation at `83aeb0`, then directly writes flag/time fields at `83aec0`, `83aeca`, `83aed6`. These are relevant to coherent application configuration, but not every field is itself a page owner.

Source hooks can give these transactions new revisions, provided every relevant direct caller/alias and both rendering producers participate. A counter increment around only the final frame call would supply neither update coherence nor source provenance. No instruction here authorizes holding an interrupt-disabled region across opaque time/mode/notification/OS calls.

## Observed ingress and the remaining closure boundary

Within the original, direct branch/pointer reference inventory finds:

- Menu entry callers `82a248`, `838a4a`, `83b4f8`. Their bodies/context are not expanded. Two immediate ordinary windows only read current page (`82a23a` and `83b4fe`); the latter publishes cause11/current-page at `83b506` and is not a new direct page store.
- Charging setter has one observed direct caller `82923e`, no fixed entry-pointer word. Upstream source/context is deferred.
- Periodic callback has pointer `83b1f8=83afe7`; its timer registration/context limits are already documented.
- Stop entry callers `82b4c2`, `83b00e`; default initializer caller `8272b0`.
- Publisher callers `83376a`, `8338a0`, `8338e8`, `83395a`, `83b218`, `83b4dc`, `83b506`. The unexamined callers' token origin, context and whether they may publish from other sources remain unknown. No Bluetooth/authentication branches are followed to classify them.

The package contains charging-base literal words only at `828ac4` and `828d10`, but those have additional consumer loads at `8288a8`, `8289bc`, `828a00`, `828a1c`, `828a30`, `828a64`, `828b3a`, `828b56`, `828b64`, `828b74`, `828bec`, `828bf0`, and `828bfe`. This bounded chunk has **not** classified the aliases/calls escaping from those consumers. The getter at `828cce` and setter at `828cda` are qualified locally; neighboring getters at `828cf6`/`828d08` read other offsets. One observed setter is not proof of a sole charging writer.

For the display base, unclassified consumers such as `83ae0a`, `83ae10`, `83ae18`, `83ae1e`, `83ae24`, `83ae5c`, `83ae64`, `83aedc`, and `83b1a2` remain exact alias-ingress candidates; the inventory includes all observed literal loads, without asserting that these are writers. Fixed-address reference scans do not exclude inherited pointers, arithmetic aliases, bulk reset/copy, opaque callback mutation, or computed ingress. Initialization/reset initialization must also be integrated with any source-owned generation. Thus the observed menu/periodic store set is actionable, but **global mutator closure is still false**.

The next bounded proof should classify these specific ordinary aliases before selecting a hook set, and separately close producer/metadata synchronization. If an ingress reaches a prohibited or opaque boundary, keep that exact boundary open. No further generic pixel-equality argument is needed: the new16 native mutator/order cases already show the precise missing source history and handoff sites.

Run `/usr/bin/python3.13 check_producers.py` for only this review's16 focused cases:4 charging bit-preservation/order cases,6 menu/cancellation cases,4 periodic transition paths,1 copy/coalescing trace, and1 native menu/queue ABA. Declared substitutions cover only ordinary getters, copy/wakeup/notification/timer/sensor boundaries and final frame capture. No unchanged layout, menu regression, or firmware suite was repeated.
