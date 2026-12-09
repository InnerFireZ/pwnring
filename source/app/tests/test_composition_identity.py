"""Bound route composition preserves frozen C5 engine, transport and owner guards."""
from pathlib import Path
import hashlib,json
A=Path(__file__).resolve().parents[1]
P=Path('/home/bako/ring/analysis/android-d24-reboot-race/candidate-root/android')
S='src/com/bako/ringlab/'
changes={'FirmwareActivity.java','FirmwareTransfer.java','FirmwareImage.java','Protocol.java','RingService.java'}
for base in ['src','res']:
 for p in (P/base).rglob('*'):
  if p.is_file() and p.name not in changes:assert p.read_bytes()==(A/p.relative_to(P)).read_bytes(),str(p)
old=(P/S/'FirmwareTransfer.java').read_text();new=(A/S/'FirmwareTransfer.java').read_text()
assert old.replace('Same version does not prove activation or boot; UART byte proof remains pending.','Activation and boot remain unproved; UART byte proof is separate.')==new
old=(P/S/'FirmwareActivity.java').read_text();new=(A/S/'FirmwareActivity.java').read_text()
for before,after in [
 ('Exact external-D18 experiment only:','Exact05->06 external-power bench experiment only:'),
 ('Preparing the exact D18 external-power bench experiment;','Preparing the exact external-power bench update;'),
 ('OPENED D18 BENCH ONLY.','OPENED BENCH ONLY.'),
 ('From/to: "+firmware','From: "+firmware+"\\nTo: "+image.version'),
 ('Same-version D18 experiment: checksum acceptance and a fresh reconnect do not independently prove a new flash copy or boot. UART byte/boot proof is separate.','Bench checksum and fresh identity readback do not independently prove native bytes or boot. UART byte/boot proof is separate.'),
 ('Start D18 bench experiment?','Start bench firmware update?'),
 ('return "RT11C_1.04.04_261129".equals(firmware);','return Protocol.supportsHidArm(firmware);')]:old=old.replace(before,after)
assert old==new,'Activity changed beyond approved wording'
old=(P/S/'Protocol.java').read_text();new=(A/S/'Protocol.java').read_text()
old=old.replace('    public static boolean supportedDevice','    public static final String R11C_HID_FIRMWARE_05 = "RT11C_1.04.05_261129";\n    public static final String R11C_HID_FIRMWARE_06 = "RT11C_1.04.06_261129";\n    public static boolean supportedDevice').replace('R11C_HID_FIRMWARE_04.equals(firmware));','R11C_HID_FIRMWARE_04.equals(firmware) || R11C_HID_FIRMWARE_05.equals(firmware) || R11C_HID_FIRMWARE_06.equals(firmware));')
old=old.replace('    public static boolean supportedDevice','    public static boolean supportsHidArm(String firmware) {\n        return R11C_HID_FIRMWARE_04.equals(firmware) || R11C_HID_FIRMWARE_05.equals(firmware) || R11C_HID_FIRMWARE_06.equals(firmware);\n    }\n    public static boolean supportedDevice')
assert old==new,'Protocol changed beyond exact version/capability compatibility'
old=(P/S/'RingService.java').read_text();new=(A/S/'RingService.java').read_text()
assert old.replace('Protocol.R11C_HID_FIRMWARE_04.equals(firmware)','Protocol.supportsHidArm(firmware)')==new,'Service changed beyond exact capability aliases'
old=(P/S/'FirmwareImage.java').read_text();new=(A/S/'FirmwareImage.java').read_text();marker='    Release experimentalReleaseFor('
assert old[old.index(marker):]==new[new.index(marker):],'Image parser/approval changed'
assert 'private static final Release[] RELEASES = {};' in new
assets=sorted(p.name for p in (A/'assets/firmware/trial').glob('*'))
assert assets==['BENCH_FIXED_UPDATER_RT11C_1.04.06_261129.bin']
assert hashlib.sha256((A/'assets/firmware/trial'/assets[0]).read_bytes()).hexdigest()=='479ab64c93ee12ca93b049622dbe39aeeae00e524ff796187e3aceb487dfd991'
for p in (P/'assets/firmware/reference').glob('*'):assert p.read_bytes()==(A/p.relative_to(P)).read_bytes()
h=A.parents[1]/'checks';h.mkdir(exist_ok=True)
(h/'composition-identity-checks.json').write_text(json.dumps(dict(passed=True,frozen_C5_engine_exact_except_status=True,Activity_exact_except_wording_and_exact_ARM_alias=True,Protocol_exact_except_05_06_compatibility_and_exact_ARM_alias=True,RingService_exact_except_ARM_and_handoff_alias=True,image_parser_and_production_approval_unchanged=True,only_exact06_trial_asset=True,device_access=False),indent=2)+'\n')
print('Composition identity PASS: frozen C5/owner/power/packet guards, exact06 asset only')
