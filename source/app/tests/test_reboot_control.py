#!/usr/bin/env python3
"""Keep the Android reboot UI bound to an owner-only advertised capability."""
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src/com/bako/ringlab"
protocol = (SRC / "Protocol.java").read_text()
service = (SRC / "RingService.java").read_text()
activity = (SRC / "MainActivity.java").read_text()
setup = (SRC / "FirmwareActivity.java").read_text()

assert 'ACCESSORY_FIRMWARE = "RT11C_1.04.29_261130"' in protocol
assert "supportsReboot(String firmware) { return ACCESSORY_FIRMWARE.equals(firmware) || ACCESSORY_FIRMWARE_30.equals(firmware) || ACCESSORY_FIRMWARE_41.equals(firmware) || ACCESSORY_FIRMWARE_42.equals(firmware) || ACCESSORY_FIRMWARE_45.equals(firmware) || ACCESSORY_FIRMWARE_46.equals(firmware) || ACCESSORY_FIRMWARE_47.equals(firmware) || ACCESSORY_FIRMWARE_48.equals(firmware) || ACCESSORY_FIRMWARE_49.equals(firmware) || ACCESSORY_FIRMWARE_50.equals(firmware) || ACCESSORY_FIRMWARE_51.equals(firmware); }" in protocol
assert "byte[] reboot() { return frame(0x72,0xf6); }" in protocol
assert "hidTrafficPaused && !hidFrame(value) && !rebootFrame(value)" in service
assert "hid.hasRebootCapability()||Protocol.supportsReboot(firmware)" in service
assert "canControlHid()&&!hid.isBusy()" in service
assert "send(Protocol.reboot()" in service
assert 'hidReboot=button("Reboot",false)' in activity
assert 'hidReboot.setContentDescription("Reboot ring")' in activity
assert 'setTitle("Reboot ring?")' in activity
assert "clears the uploaded HID script and current owner session" in activity
assert "service.canRebootRing()" in activity
device_card = activity[activity.index("autoConnect=new Switch"):activity.index("content.addView(deviceCard)")]
hid_panel = activity[activity.index("private void buildHidScripts()"):activity.index("private static String hidCoreStatusText")]
assert device_card.index("autoConnect") < device_card.index('hidReboot=button("Reboot",false)')
assert 'new LinearLayout.LayoutParams(dp(92),dp(40))' in device_card
assert 'hidReboot=button("Reboot",false)' not in hid_panel
assert 'hidAdvanced.setVisibility(View.GONE)' in hid_panel
assert 'hidArm=button("Upload & arm for next host",false)' in hid_panel
assert 'hidDisarm=button("Disarm next-connection run",false)' in hid_panel
assert 'firmwareFlip=button(firmwareChoices,"FW51 · beta"' in setup
assert 'firmwareFix' not in setup
assert 'firmwareStock=button(firmwareChoices,"FW17 · original"' in setup
assert 'firmwareCharge' not in setup
assert 'firmwareLatest' not in setup
assert 'firmware25' not in setup and 'firmware28' not in setup and 'firmware29' not in setup
assert 'firmwareFlip.setVisibility(View.VISIBLE);firmwareStock.setVisibility(View.VISIBLE);' in setup
print("Android live reboot capability and FW47-beta/original firmware menu checks passed")
