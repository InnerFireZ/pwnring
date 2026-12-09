# Bounded offline producer lead

A justified next current-code region is **816154..816354**, split into two fixed 256-byte reads at **816154** and **816254**. The anchor is an actual current instruction: captured `8163fa BL816154`, immediately after a state-byte bit0 update and `r0=0`. This follows a real call edge rather than translating an SDK address.

Three primary SDK variants each contain exactly one matching ten-byte state-initializer sequence. Their corresponding state-update targets sit in the same local module as a B0-capable message emitter. The a_0 SDK chain is `814d70 ->814ad4 ->814b40 ->814bac`; its emitter selects the message queue or a synchronous B0 callback branch. The proposed 512-byte current neighborhood should expose the actual constructor's emitter call and nearby implementation/literals if this structural lead holds. It does not establish current producer behavior until captured and checked.

The SDK mapping is explicitly incompatible with blind transplantation: its delivery-mode byte is **207457** and callback word **207788**, versus current measured **207455** and **207768**. Exact current mode, callback and resolver signatures do not match any of the three SDK images. No fixed address offset is accepted.

The search checked 47 old code captures and excluded 17 RAM captures. No mode/callback literal match was found in those historical code captures. Old captures remain lead provenance only. Primary GAP library objects expose configuration/public wrappers and vendor-extension glue; they do not contain the B0 state producer implementation.

`producer-leads.json` records source hashes, unique-pattern checks, SDK-only callsites, exclusions, and the current exact call. `sdk-producer-excerpts.txt` contains bounded SDK disassembly. `find_producer_leads.py` reproduces the central search and structural checks.

No helper plan, installation, app, radio, firmware image, or production binding changed. Epoch ordering remains unverified and `flash_ready=false`. This chunk stops here.
