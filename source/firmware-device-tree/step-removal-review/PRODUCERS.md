# Step producers and bounded retirement result

**0 bytes currently qualified for overwrite.** Page2 identity from `IDENTITY.md`
remains accepted. This chunk enumerates the eight getter callers, identifies a
direct producer and tests its ABI; it does not remove shared activity history or
infer algorithm ownership from the getter's name. Current stock17 SHA256 remains
`2d0f480efde36a17bdd1896020fff2a4f2b3105da72077b1d0b9664a29aaf1c2`.
No canonical edits, APK build, device, native ROM, security/lifecycle or updater
configuration work occurred.

## All observed getter callers

| BL site to `831a46` | Current classification |
| --- | --- |
| `82af9a` | Already-qualified command48 today-step serializer `82af8c`. |
| `82b08c` | Unfollowed caller; nearby PUSH candidate `82b040` is not a qualified function boundary. |
| `82c7fc` | Unfollowed caller; nearby PUSH candidate `82c7c2`. No step-only ownership claim. |
| `8309a0` | Unfollowed caller; nearby PUSH candidate `830956`. |
| `830b46` | Unfollowed caller; nearby PUSH candidate `830b3c`. |
| `830c5e` | Unfollowed caller; nearby PUSH candidate `830c20`. |
| `830c66` | Second site in that same unqualified caller candidate. |
| `8388f2` | Qualified page2 branch in shared renderer `8387d8`. |

Exact BL bytes and source pins are in `producer-reference-map.json`. No function
body was inferred from proximity to a PUSH alone. The object has literal words
`831be8=20bb04` and `831d1c=20bb10`, with31 PC-load candidates recorded. Those
candidates are not a completed writer/ownership map.

## Five selected application functions

| Function | Evidence and retirement consequence |
| --- | --- |
| `831910..831a3e` | Clears64 bytes at `20bb10` and24 at `20bb50`, rebuilds totals/history across multiple descriptors and fields, and reads another descriptor's state. Its64-byte clear includes the step word and the different fields used by the tested aggregation modes. Not a step-only initialization range. |
| `831afe` | Four-mode aggregator, main body through `831be8` plus out-of-line code `831c00..831c0c`. Mode0 uses current-minus-previous step fields; modes1/2/3 use other independent fields. Shared literal pool lies between main body and continuation. Whole-function deletion would affect retained metric paths. |
| `831a84..831aa2` | Direct step increment producer,30 code bytes. `831a84` loads base `20bb04`; `831a86` saves LR; store `831a90` adds R0 to word `20bb14`, capped at99999 by optional store `831a96`. It then calls `83fc30(1,delta)` and branches to shared POP epilogue `8317e6`. |
| `831ad4..831afe` | Calls two history-reset boundaries and clears the same64+24-byte spans. It is a shared reset, not an isolated counter clear. Configuration internals are not analyzed or reproduced. |
| `831a72..831a84` | Gets a current day/time-related value, subtracts input, narrows to16 bits and calls `8317fc`, then uses shared epilogue. The callee is unqualified here; no step-only claim or retirement follows. |

The producer's sole observed external direct BL is `83315e -> 831a84`.
Its only observed internal branch targets `831a98`. A scan of all byte-aligned
pointer words and all payload halfword branch/ADR encodings finds no address word
or ADR into the30-byte producer. Arbitrary computed ingress is not globally
disproved. Literal addresses `831be8` and `831bfc`, shared epilogue `8317e6`, and
history helper `83fc30` must remain untouched; none is counted free.

## Focused proof

```sh
/usr/bin/python3.13 analysis/r11c-1304-stock/step-removal-review/check_producers.py
```

PASS: four actual producer executions, including zero delta and saturation.
Only word `20bb14` changes in the100-byte synthetic object; saved registers,
SP and stack redzones survive. The helper receives exactly type1/delta. Its
modeled return values0,1,12345678hex andffffffff are all forwarded as R0.
This proves the outer return dependency; it does not prove the helper's actual
return values or side effects. A blanket zero-return/BX-LR retirement cannot yet
be called ABI-safe without reviewing the caller's use of that return.

Four actual executions of the shared aggregator's modes0/1/2/3 produce70/200/10/30
from separate current-minus-previous fields. Its object remains unchanged; only
the supplied result array/summary and scratch stack are written. This provides a
concrete retained-mode control against treating the aggregator as step-only.

RAM and inputs are synthetic. History helper `83fc30` records arguments and
returns supplied values. Calendar/time and history lookup boundaries return0 in
aggregator tests; unsigned division is modeled. No callee body beyond the selected
functions/shared POP is analyzed, and no ROM bytes execute. These are ordinary
state/ABI fixtures, not physical sensor or firmware-install evidence.

## Measured capacity and precise remaining gap

The direct producer is30 raw bytes, original SHA256
`3221a2d5df1b225e18b49facf4a5e9fd58278f32e16e32013584d874f734668f`.
A two-byte retained entry would leave at most28 raw interior bytes, **conditional
and not qualified**. The previously identified page case10B/getter8B/serializer
120B are still not approved overwrite ranges either. No storage, shared literal
or algorithm bytes are counted to cover the407-byte full-build deficit.

The next discriminating boundary for the small producer is the continuation at
`833162` after its sole observed BL, plus the type1 history-helper contract at
`83fc30`: does the caller ignore R0, and what retained behavior depends on that
history update? Separately, the unvisited getter callers and other object-load
sites must close production/storage/reset dependencies before any larger
step-only algorithm range is claimed. This five-function chunk stops here.
No deletion, arbitrary-range contract, physical behavior or release approval.
`flash_ready=false`.
