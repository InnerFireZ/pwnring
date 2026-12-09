"""Exact capability aliases, narrowly composed over immutable Android55 rev1."""
from pathlib import Path
import hashlib,json,subprocess,tempfile
A=Path(__file__).resolve().parents[1];P=Path('/home/bako/ring/analysis/android-55-fixed-updater-ota/candidate-root/android');S='src/com/bako/ringlab/'
helper='    public static boolean supportsHidArm(String firmware) {\n        return R11C_HID_FIRMWARE_04.equals(firmware) || R11C_HID_FIRMWARE_05.equals(firmware) || R11C_HID_FIRMWARE_06.equals(firmware);\n    }\n'
for p in (P/'src').rglob('*.java'):
 old=p.read_text();new=(A/p.relative_to(P)).read_text()
 if p.name=='Protocol.java':assert old==new.replace(helper,'')
 elif p.name=='RingService.java':assert old.replace('Protocol.R11C_HID_FIRMWARE_04.equals(firmware)','Protocol.supportsHidArm(firmware)')==new
 elif p.name=='FirmwareActivity.java':assert old.replace('return "RT11C_1.04.04_261129".equals(firmware);','return Protocol.supportsHidArm(firmware);')==new
 else:assert old==new,p
for p in (P/'assets').rglob('*'):
 if p.is_file():assert p.read_bytes()==(A/p.relative_to(P)).read_bytes()
assert(P/'AndroidManifest.xml').read_bytes()==(A/'AndroidManifest.xml').read_bytes()
java='''import com.bako.ringlab.*;public class CapabilityAliasCheck{public static void main(String[]a){int checks=0;for(String fw:new String[]{Protocol.R11C_HID_FIRMWARE_04,Protocol.R11C_HID_FIRMWARE_05,Protocol.R11C_HID_FIRMWARE_06}){if(!Protocol.supportsHidArm(fw)||!Protocol.supportedDevice(Protocol.HARDWARE,fw)||Protocol.supportedDevice("RT11CR_V1.0",fw))throw new AssertionError(fw);checks++;}for(String fw:new String[]{null,"",Protocol.R11C_HID_FIRMWARE,Protocol.R11C_HID_FIRMWARE_02,Protocol.R11C_HID_FIRMWARE_03,"RT11C_1.04.07_261129","RT11C_1.04.05_261130","RT11CR_1.04.05_261129","unknown"}){if(Protocol.supportsHidArm(fw))throw new AssertionError(fw);checks++;}System.out.println("Capability aliases PASS:"+checks+" exact04/05/06 supported; older/future/wrongdate/HW/null refused; packet/owner/C5/asset source unchanged");}}'''
runs=[]
with tempfile.TemporaryDirectory(prefix='android55-alias-')as folder:
 p=Path(folder);(p/'CapabilityAliasCheck.java').write_text(java)
 for command in [['javac','--release','8','-d',str(p),str(A/S/'Protocol.java'),str(p/'CapabilityAliasCheck.java')],['java','-cp',str(p),'CapabilityAliasCheck']]:
  r=subprocess.run(command,text=True,capture_output=True,check=True);runs.append(dict(command=command,stdout=r.stdout,stderr=r.stderr,returncode=r.returncode))
H=A.parents[1]/'checks';H.mkdir(exist_ok=True);(H/'capability-aliases.json').write_text(json.dumps(dict(passed=True,source_delta_only_exact_capability_aliases=True,rev1_manifest_assets_exact=True,mutating_HidTransfer_and_C5_engine_unchanged=True,device_access=False,runs=runs),indent=2)+'\n');print(runs[-1]['stdout'].strip())
