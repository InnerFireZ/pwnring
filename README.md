# PwnRing

Android companion app + firmware for the **RT11C BLE smart ring** (R11C hardware).
The app drives the ring's micro-LED display, indicator LEDs and button, and —
on demo firmware — makes the ring work as a **wireless BLE HID keyboard**: it
pairs to a phone in one tap, types a prepared payload over the air, and
disappears again.

![Boot flourish — the ring preview lights "1337" on placement](docs/boot-flourish.gif)

## What the app does

- **Keyboard (HID)** — types a prepared text/script on a paired phone as a
  standard BLE keyboard (HOGP). Button gestures (single / double / hold) arm
  the run; custom name, URL and source are editable per script.
- **Text** — pushes short messages (≤25 chars) to the ring's own display, live
  preview with scroll modes, speed control and play/pause.
- **Button** — maps ring single/double/hold presses to actions: scroll speed,
  media play/pause, next track, saved message, battery, time, last
  notification, LED blink, or no-op.
- **LEDs** — red/green indicator blink plus a live execution LED while typing.
- **Alerts** — relays the last notification onto the ring (privacy-aware).
- **Battery** — BLE Battery Service polling + charging state, low-battery hint.
- **Owner model** — one phone holds the controller role with auto-reconnect;
  a second phone can be paired for demos without touching the owner.
- **OTA firmware** — flashes and switches ring firmware over BLE from inside the
  app: stock FW routes plus the pinned beta below, one tap, no PC or UART.

## The demo trick (FW48)

Demo firmware **FW48** = FW47 + the stock 9600-baud UART fix (FW41–47 drove UART0 at
2 Mbps while the display decoded 9600 — garbled wire; FW48 restores the stock
-divider values and self-heals the TX latch). FW47 in turn is FW46 + a single runtime block: after the HID payload
finishes, the ring **releases on its own** — it leaves keyboard mode and drops
the paired phone's HOGP link ~1.2 s after the last keystroke, while the owner
app silently reclaims. The target phone never sees a Disconnect. Proven
end-to-end on device: ring typed its payload on the victim, self-released,
owner auto-reconnected.

## Get started

**You need:** the ring, one Android phone (8.0+) with Bluetooth.

1. Install the app: `apk/pwnring-0.7.106.apk`.
2. Open it, tap **Connect**, allow the Bluetooth prompt.
3. Charge the ring to **50%+** (the app gate-checks battery before flashing).
4. Tap **Ring setup** → pick **FW49 · beta** → one tap flashes the ring over
   BLE and reboots it onto the demo firmware. Stock **FW17 · original** ships
   too, so you can roll back. No PC, no cable.
5. When the ring comes back: tap **Restore owner access**, then **hold the
   ring button for 2 seconds**. The app confirms owner within seconds.

## Owner access (how protection works)

- Your phone holds the **owner** role. Only the owner can drive the ring —
  anyone who pairs to it gets nothing until you arm them (below).
- Owner lives in the ring's RAM. After any **reboot** (or battery death) the
  claim is gone: tap **Restore owner access** → **hold the ring button 2 s**.
  That hold is the only button step — afterwards protection is passive.
- Owner denied? In the phone's **Bluetooth settings**, set the ring's
  **Input device** to **OFF**, then **Restore owner access** + 2 s hold again.
- Auto-reconnect is on: after a demo the owner phone silently reclaims.

## Running a demo (one round)

1. Owner phone: connected, owner confirmed (step 5 above, or just wait —
   auto-reconnect does it).
2. On the **Keyboard** tab, write your payload in the script composer
   (default: `1337`) — or import a `.txt` / apply a template — then tap
   **Upload script**.
3. Under "Run the uploaded script on:" tap **Another device**. The ring now
   opens pairing for a second phone.
4. On the target phone: **Bluetooth → pair with the ring** (it appears as a
   keyboard). Needed once; the pairing survives.
5. **Tap the ring button.** The ring types your script into the target phone
   exactly like a keyboard, keystroke by keystroke.
6. When the payload finishes, the ring **releases itself**: ~1.2 s after the
   last keystroke it exits keyboard mode and drops the target link on its own.
   The target never sees a disconnect prompt; the owner phone reconnects by
   itself. Next round = pair is already there, tap again (re-claim owner only
   after a ring reboot).

## Repository layout

| Path | Contents |
|---|---|
| `apk/pwnring-0.7.106.apk` | App **0.7.106 / versionCode 133** (public build) |
| `firmware/original/RT11C_1.00.12_250610.bin` | Original stock firmware **FW12** — sha256 `cb9cc77ff9db…e968a` |
| `firmware/beta/RT11C_1.04.48_261208.bin` | Beta **FW48** (rollback target the app bundles) — sha256 `a05e1c87…87ed2` |
| `firmware/beta/RT11C_1.04.49_261208.bin` | Beta **FW49** (same bin the app ships; HID wait-exit safety timers) — sha256 `ab9a01d5…feddf0` |
| `source/app/` | Full Android app source — Java, programmatic UI, BLE HID + GATT service, OTA flasher, host tests, `build.py` APK driver |
| `source/firmware-fw47-buildtree/` | Firmware source that built FW47 (patched runtime-port + owned firmware tree) |
| `source/firmware-device-tree/` | Base RT11C device tree stock the overlay patches onto |
| `source/sdk-reference/` | Vendored Realtek BEE3 SDK_V1.4.1 reference snapshot used by the build |

## Build

- **APK**: `python3 source/app/build.py` — refuses to build unless every pinned
  firmware image matches its sha256 (release bins ship inside the APK assets).
  Self-tests run as part of the build.
- **Firmware**: built from the device tree + overlay + SDK snapshot with
  the project's own `build.py` (ARM toolchain + pinned linker script).

## Status

Beta. `flash_ready=false` — repeatability and new-ring gates are still being
recorded before release. Ring owner state is RAM-only: after a ring reboot,
re-claim owner in the app (**Restore owner access** → hold the ring button
2 seconds — see above).

**Experimental software** — the ring firmware and app here are beta: flash and
use at your own risk. No warranty, no guarantee the beta bins survive every
ring's quirks. The original FW12 stock bin ships alongside for rollback.

---

© 2026 innerfirez · [MIT License](LICENSE)
