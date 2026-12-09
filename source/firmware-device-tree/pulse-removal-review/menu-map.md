# Qualified heart-menu mapping and removal proof

Current stock17 only, SHA256
`2d0f480efde36a17bdd1896020fff2a4f2b3105da72077b1d0b9664a29aaf1c2`.
No production source/image/device changes. The user authorizes removing heart-rate
measurement. Root has now qualified page3 against the named preserved phone
request and actual native menu/getter paths; see `heart-identity-checks.json`.

Correction, 2026-11-26: cause `0f` reaches the queued screen formatter. The old
opposite statement, including the hard-coded `False` field in frozen
`menu-check.py` / `menu-checks.json`, is incorrect. Those menu comparisons model
the publisher and do not execute the consumer; their result cannot establish
consumer behavior. Actual consumer/switch/formatter executions are now recorded
in `../step-removal-review/identity-native-checks.json` and
`../display-transport-port/caller-context-review/caller-checks.json`. Cause `0e`
is the ignored control. Frozen fixture bytes/receipts remain preserved for their
existing source-hash and menu-caller proof, with this interpretation superseded.

## Exact source mapping

- Ordinary short-menu handler83b1a8 uses current page20dbc1 and saved page20dbb9.
  Cause11 increments at83b224, retains page12 at83b220/222, skips4 to5, and wraps6
  to1. The observed unmodified cycle is1,2,3,5. Cause0f restores the saved page,
  with existing0/6 fallbacks and4-to5 normalization.
- Its actual event edge is83b218 ->838aca, then827128(0,3cb). Consumer838a58
  routes cause0f through838aaa to queued formatter8387d8, which supplies a
  complete16-byte frame to83af72 at838a1e. The consumer is not itself the formatter.
- The separate periodic measurement renderer's actual prologue is83afe6,
  not83aff8. It transfers current page
  into measurement state20dbb6 at83b072/74. Page3 is compared at83b108/114 and page7
  at83b10c/118. Page3 builds frame[0]=3/frame[1]=2; page7 builds3/0.
- Measurement start/stop adapter83af84 maps page3 to mask1 and page7 to mask20hex,
  through833dca/833db0. The renderer gets page3's value from83590c, checks40..220,
  and uses834158 for page7. Getter83590c reads state20bdec+2 when its+4 mode is2,
  otherwise+12. Getter834158 reads20be78.
- Start833dca posts message{kind3,operation1,payload=mask} through827448; existing
  consumer833dfe forwards operation1 to8357a8. Root's independent identity proof ties named TYPE_HEARTRATE1/command69 to mask1
  and getter83590c, and named bloodoxygen3 to page7/mask20/getter834158 as a control.
  Page3 is therefore qualified by source/actual mapping, not range or glyph alone.

The root's `m_heart_rate_timer_id` evidence remains separate. Its callback is
shared by measurement modes, so no timer-body reclamation follows from this
mapping. No heart-only reclaim range is qualified here.

## Fixed heart-page3 skip proposal

With page3 identity qualified, preserve the stock special branches and use two
tiny Thumb-1 leaf helpers (actual source in `../runtime-port/menu-binding/`):

1. Replace83b224 `401cc0b2` (increment/uxtb) with BL to12-byte helper: perform the
   same increment/uxtb, normalize resulting3 to5, return. The existing4-to5 and
   6-to1 paths stay intact; page12 branches around this call.
2. Replace83b24e `68790028` (saved load/compare0) with BL to14-byte helper: load
   saved page, normalize3 to5 and save it, compare0 and return with those flags.
   The original wake branch then keeps its existing0/4/6 handling. Do not merely
   change the old compare4 to3: that would allow stale saved4 to be restored.
3. Change cold UI initialization83b2a6 `0321` to`0121`, so initial current page
   is1. A tap skip alone would leave the initial page at3.

The helpers use only R0/condition flags and total26 bytes; no writable state or
extra OS/native calls. Existing83b1a8 saves LR before the proposed BLs. Actual
production addresses/placement and measurement-disabling patch remain root work.

## Runnable proof

```
/usr/bin/python3.13 analysis/r11c-1304-stock/pulse-removal-review/menu-check.py
```

Passed1044 actual native original/proposal comparisons: all256 current-page tap
inputs; all256 saved pages with current1/3/12; representative saved pages with
current0/6; plus full cycle1->2->5->1 repeated, stale current3, stale saved3 and4,
and unchanged page12 tap. All app-state bytes remain original except the intended
current/saved page normalization. Saved registers, stack and redzones survive.
The script validates every helper instruction as2-byte Thumb-1, rejects3 changed
originals, and pins the exact original patch-site bytes in JSON.

Eligibility/mode queries, uptime and event publication are explicitly substituted;
menu83b1a8 and temporary helper instructions execute. Renderer mapping above is
static instruction evidence, not actual sensor or LCD behavior. The test creates
only emulator memory changes, never an image or production patch.

The identity receipt SHA256 is
`fb33cef9fda4e29817d35f70d8ae2d2eb795579e35dfe82f7948b104813c552f`;
both menu checks validate its checker/APK/request-source hashes.

Unverified: actual measurement removal outside the menu, physical menu behavior
and final placement. `heart_page_identity_qualified=true` and
`flash_ready=false`.
