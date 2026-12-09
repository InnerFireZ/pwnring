# CURRENT — normal display owner versus refresh data

The native source distinguishes a stable page from changing refresh content. A normal-frame observer could use that distinction to avoid cancelling a placement lease on every periodic refresh. The existing exports do **not** yet supply coherent owner/configuration generations, charging-transition observation, or arbitration between the producers. This review qualifies metadata and candidate observation points, not an installed model backend.

Scope: supplied current R11C stock17 original SHA256 `2d0f480efde36a17bdd1896020fff2a4f2b3105da72077b1d0b9664a29aaf1c2`. Three renderer/getter functions are byte-pinned in `model-checks.json`; two existing transition functions are reused. No additional native Bluetooth, authentication, lifecycle, ROM implementation, peripheral operation, driver, or canonical source was examined or changed. `flash_ready=false`.

## Five-function boundary

| Function | Source-backed observation |
| --- | --- |
| `8387d8..838a26` queued formatter | Original R0 selects the page. R1 is overwritten by the brightness loads before the switch; the second queued argument is not an owner discriminator here. A complete16-byte stack frame reaches `838a1e -> 83af72`. |
| `83afe6..83b184` periodic renderer | The latched measurement page is `20dbb6`, with active flag `20dbb5`. The elapsed counter `20dbb4`, phase `20dbb7`, and value `20dbb8` can change without changing that page. Final frame boundary is `83b17e -> 83af72`. |
| `828cce..828cda` charging getter | Reads bit0 of `209aa4`. The address and bit operation execute in the new periodic fixtures. This says which flag is consumed; charging flag producers and their sequencing are outside this chunk. |
| Existing `83b1a8` menu transition | Checks charging before selecting/publishing a page. Its ordinary noncharging path resets measurement counters/active state, updates current page `20dbc1` (and saved page `20dbb9` as applicable), then publishes cause0f with selected page as argument. The earlier original/candidate menu proofs remain the evidence for the patched menu behavior. |
| Existing `83ae8e` configuration application | Maps configuration fields to brightness, orientation, a direct flag and start/end minute values. Its exact inputs, reads and substitutions are frozen in `resource-gate-review/`. The whole producer/configuration transaction is not serialized by this function. |

The queued action consumer already copies two6-byte records to its stack before clearing the pending region; cause0f supplies signed halfwords from record+2/+4 to the formatter. The selector is therefore the captured action's page, not necessarily the current global page at submission time. No source-generation field exists in this record as presently qualified. The review does not equate arbitrary selectors with valid menu states or infer screen meanings from segment patterns.

## Stable identity and refresh fields

For queued draws, the strongest source-backed page identity is the original formatter selector. The native switch's cases1/2/3/7 exercise different branches; changing clock/value data while holding the selector constant changes pixels. Selector3 and7 also start/ensure the periodic timer. The test with selector2 and second argument999 produces exactly the same frame as argument0, confirming that argument is not retained by this formatter.

For periodic draws, the page identity is the latched measurement page `20dbb6`. Current menu page `20dbc1` is consulted when starting a measurement at `83b058/62/72`; established active refreshes branch on the latched page at `83b09a`, `83b106`, and `83b112`. A controlled mismatched input with current page5 and active measurement page3 produces the same frame as current page3. This is a discriminating function-contract case, **not** proof that the mismatch is a reachable stable stock state.

Two page3 calls with different phase values produce alternating frames; two page3 numeric values and two page7 numeric values also produce different frames. These refresh values must not themselves increment a logical owner generation. A queued page3/7 draw and a periodic draw for that same page could belong to one owner session, but source-kind alone does not prove they do. Matching requires a shared, authoritative session/generation supplied at selection/start, not equality of pixel bytes or global page alone.

Charging is an independent invalidation input. If `828cce` reports true, periodic execution calls the already reviewed stop routine `83afc4`, clears the active/mode bytes and returns **without a frame**. Both flag values1 and3 take this path. The menu handler also refuses its noncharging selection path while charging. Consequently, watching only `83af72`, `838a1e`, or `83b17e` cannot observe every charging transition. This chunk does not identify which queued selector, if any, represents a charging screen; selectors10/16 are retained as numeric selectors without a guessed semantic class.

Configuration is separate from changing data. Both renderers load brightness on/off bytes `20dbc3/4` into frame offsets8/9; glyph lookup can read pointer `20dbc8` later. Orientation `20dbc5` is consumed further downstream by the common emitter wrapper after these pre-transform frames have been constructed. A cache must bind copied bytes to the configuration used for rendering and transformation. Capturing the current global configuration only at the final call is insufficient.

## Coherence witnesses and candidate observer contract

The21 focused native cases comprise9 queued frames,9 periodic cases, and3 controlled producer-interleaving witnesses. They execute the real formatter, periodic branches, charging getter, switch helper and existing pure formatting helpers, then capture before `83af72` can touch UART/pads. Time/value/readiness getters, timer/control helpers and the final submission are explicit substitutes. The3 mutations are declared possible interleaving models, not observations of an actual scheduler or IRQ.

The witnesses establish why a last-frame cache or endpoint snapshot is insufficient:

1. Updating the brightness bytes between `8387e8` and `8387ee` yields a frame containing old on-byte3 and new off-byte12, while submission-time state contains9/12.
2. A queued selector2 still draws its page2 branch after a controlled current-page change to5. Submission-time current page cannot relabel that frame as page5.
3. A controlled2→5→2 transition during rendering leaves the complete endpoint state snapshot unchanged and the same final frame, despite an intervening owner change. Comparing entry/exit field values cannot detect that history.

An implementable future interface therefore needs the following **provided inputs**, rather than inferred freshness:

- A render token carrying the selected logical page/session and owner generation. Queued work needs the generation captured with publication; periodic work needs the matching active session for `20dbb6`.
- Explicit owner transitions, including charging/power ownership and measurement cancellation, that invalidate outstanding render tokens even when no frame is emitted.
- Configuration revision/coherence covering the full frame construction and downstream orientation transform. Every relevant writer and both render producers must participate in a proven synchronization protocol; an unprotected counter increment or endpoint comparison is not enough.
- A final observer that copies the16-byte frame before its stack lifetime ends and accepts it only while that token/configuration remain current. A same-owner refresh may replace the cached restoration frame without cancelling the lease; stale or incoherent work cannot update the cache or restore a superseded owner.

These are interface requirements, not a newly implemented producer or a claim that all owner/configuration writers are known. The concrete missing inputs are the shared render/selection generation and synchronized charging/configuration transitions across the APP and possible timer producer. The separate SDK timer-context review supports distinct preemptive producers under the SDK model, while actual callback conformance remains unproved. Without those inputs, no authoritative normal-model backend is qualified. Display resource admission, complete-frame arbitration, UART/pad/IRQ/DMA ownership and physical completion remain independent open gates.

Reproduce only the new focused cases with `/usr/bin/python3.13 check_model.py`. Existing menu, layout and writer suites were not rerun.
