#!/usr/bin/env python3
"""Auto-return capability must observe a fresh normal-name advertisement before reconnecting."""
from pathlib import Path

root=Path(__file__).resolve().parents[1]
service=(root/'src/com/bako/ringlab/RingService.java').read_text()
protocol=(root/'src/com/bako/ringlab/Protocol.java').read_text()

assert 'supportsHidAutoReturn(String firmware) { return ACCESSORY_FIRMWARE_30.equals(firmware) || ACCESSORY_FIRMWARE_41.equals(firmware) || ACCESSORY_FIRMWARE_42.equals(firmware) || ACCESSORY_FIRMWARE_45.equals(firmware) || ACCESSORY_FIRMWARE_46.equals(firmware) || ACCESSORY_FIRMWARE_47.equals(firmware) || ACCESSORY_FIRMWARE_48.equals(firmware); }' in protocol
assert 'CAP_AUTO_RETURN=8' in (root/'src/com/bako/ringlab/HidTransfer.java').read_text()
assert 'hid.hasAutoReturnCapability()||Protocol.supportsHidAutoReturn(firmware)' in service
assert 'record.getDeviceName()' in service
assert 'Protocol.normalRingName(record.getDeviceName())' in service
assert 'matches("R11C_[0-9A-F]{4}")' in protocol
assert 'address.equals(device.getAddress())' in service
assert 'resumeAfterHidReturn(this)' in service
assert 'result.getDevice().getName()' not in service
assert 'handler.postDelayed(hidReturnTimeout,300000)' in service
assert 'putBoolean("manual_disconnect",false).putBoolean("hid_handoff",false)' in service
assert 'if(autoReturn)waitForHidAutoReturn();else disconnectNow();' in service
print('HID auto-return capability PASS: live flag with legacy FW30 fallback, exact address and fresh advertised normal name')
