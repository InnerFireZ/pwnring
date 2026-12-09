# Frozen staged bridge: measured failure and source review

Subject object SHA256:
`cf6cdb28340f0e106bb3fdb92bb26bfe1edb144cff51419885d22f144ce69d9f`.
The exact source, flags and owner test receipts are frozen alongside it.

## Measurement

The source integration contains14707 immutable flash bytes: +654 versus the
pure634-byte-module candidate, or +1288 versus preferred64e. It retains all27
existing roots, both staging exports and all8 new coordinator/bridge exports.
The only allocated writable ELF section remains the600-byte event queue.
The bridge reserves40 bytes at20eb38..20eb60 (36 coordinator +4 generation),
leaving160 private bytes by the source owner's ledger; no native backend resource
storage is included in that40-byte reservation.

The actual strict all-range executable link rejects the two genuine unresolved
ports, `runtime_placement_model` and `runtime_placement_submit`. No definitions,
ignored-symbol flags, backend aliases or no-op stubs were added. No executable or
OTA was created. The supplied ET_REL object remains a partial diagnostic.

The previous pure-module link's300-byte headroom is short354 bytes against this
654-byte source addition. This is a comparison with that chosen placement, not a
successful final staged map. The absolute raw budget is14368 bytes (11828 append
+2540 approved raw holes);14707 bytes exceeds it by **339 bytes before backend
bodies**, even if every raw hole byte could be packed. Current fixed selection
also puts118-byte `exit_mode` into its old116-byte hole. Linker undefined-symbol
refusal occurs before final placement diagnostics, so no exact staged headroom is
claimed. Repacking tiny fragments cannot overcome the absolute339-byte deficit.

`fit.json` records both comparisons, the exact strict command/error and all pinned
sources. `check_staged_fit.py` replays this frozen snapshot after upstream changes.

## Source review

The bridge explicitly requires an authoritative current normal frame plus a
nonzero owner generation for this epoch. A generation change invalidates the
lease/model, and only a bounded whole-packet backend result1 counts as submitted.
It does not cast the old void display entry or claim physical completion.
The backend functions are absent, as required by the measured unresolved list.

Command9 remains behind the existing source command guards/cache. Reserved bytes
12..14 are checked; acceptance/status uses the existing correlated response.
Physical fallback, legacy direct output and source epoch transitions explicitly
invalidate; higher-priority source operations cancel. These hooks are not a
complete publisher of native stock screen/charging ownership, which is why the
authoritative model/backend contract remains unbound.

The frozen code prevents pending SHOW submission from poll and gates stale-event
polling. A focused independent ASan/UBSan witness nevertheless establishes this
RESTORE retry behavior: one failed request attempt, a second backend call in the
same-command postlude, and a third call on a cached-command postlude. See
`restore_retry_review.c` and `restore-retry-review.json`.

This witness proves repeated **calls while pending**, not repeated accepted or
visible frames: result0 in the declared host backend accepts no frame, and a
later result1 advances phase so further polls stop. Runtime owner was asked to
make the command/cache-versus-background retry policy explicit under the protocol
cache contract. No native corruption or physical duplication is claimed.
The owner's159 functional/M0 checks and six sanitizer variants remain valid for
their stated fixture coverage; they do not cover this failed-RESTORE postlude
case or supply a real backend. No production source was edited by this reviewer.

## Remaining functional evidence

- Genuine native BLE command/source adapter and subscription publisher: stock
  callback has seven arguments while the custom interface consumes captured
  epoch/peer metadata; registration alone is not producer installation.
- Application serialization and lifecycle/stack-ready/completion publishers,
  including actual completion correlation, remain uninstalled/unqualified.
- Authoritative all-writer display model/invalidation, current-model restore,
  bounded whole18-byte submission, UART IRQ/DMA/power ownership and external
  controller gap/abort/resynchronization remain unqualified. The old void sender
  can spin; FIFO drain is not visible-output acknowledgment.
- Installed stock12 whole-image validation/commit/reset, active/temp bank/copy
  geometry and retained boot-environment compatibility with the custom app remain
  unqualified. Matching SDK/UUID/header metadata is not that transition proof.

Canonical packing/prepare selection and release gates remain unchanged. No
approved asset, OTA or flash action; `flash_ready=false`. These measurements are
not an estimate that working firmware is nearly finished.
