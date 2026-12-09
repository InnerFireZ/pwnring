"""Public API constants and exact manifest mask; no framework/device dispatch claim."""
from pathlib import Path
import xml.etree.ElementTree as ET,subprocess,tempfile,json,hashlib
A=Path(__file__).resolve().parents[1];H=A.parents[1];R=Path('/home/bako/ring');P=R/'analysis/android-d18-connection-diag/candidate-root/android';ns='{http://schemas.android.com/apk/res/android}'
def activity(path):return next(x for x in ET.parse(path).getroot().find('application').findall('activity')if x.get(ns+'name')=='.FirmwareActivity')
old=activity(P/'AndroidManifest.xml').get(ns+'configChanges');new=activity(A/'AndroidManifest.xml').get(ns+'configChanges');assert old=='orientation|screenSize'and new=='orientation|screenSize|keyboard|keyboardHidden'
assert(A/'AndroidManifest.xml').read_text().replace('android:versionCode="55"','android:versionCode="53"').replace('android:versionName="0.7.28-benchD24"','android:versionName="0.7.26-benchD18"').replace('orientation|screenSize|keyboard|keyboardHidden','orientation|screenSize')==(P/'AndroidManifest.xml').read_text()
for parent in[P/'src',P/'assets',P/'res']:
 for p in parent.rglob('*'):
  if p.is_file() and '/trial/'not in str(p) and p.name not in ['FirmwareActivity.java','FirmwareTransfer.java','FirmwareImage.java','Protocol.java','RingService.java']:assert p.read_bytes()==(A/p.relative_to(P)).read_bytes(),str(p)
# Activity-only preflight behavior is covered by actual owner-preflight models.
java='''import android.content.pm.ActivityInfo;public class KeyboardConfigCheck{public static void main(String[]args){int before=ActivityInfo.CONFIG_ORIENTATION|ActivityInfo.CONFIG_SCREEN_SIZE;int added=ActivityInfo.CONFIG_KEYBOARD|ActivityInfo.CONFIG_KEYBOARD_HIDDEN;int after=before|added;if(before!=0x480||added!=0x30||after!=0x4b0)throw new AssertionError();int observedOldHandles=0x483,observedChange=0x30;if((observedChange&~observedOldHandles)!=0x30||(observedChange&~(observedOldHandles|added))!=0)throw new AssertionError();for(int change:new int[]{0x10,0x20,0x30})if((change&~after)!=0)throw new AssertionError();System.out.println("Public ActivityInfo constants/manifestmask PASS:0x10|0x20=0x30; sameobservedchangedbits nowcovered; no realframeworkdispatch asserted");}}'''
runs=[]
with tempfile.TemporaryDirectory(prefix='d18-keyboard-config-',dir='/tmp')as tmp:
 t=Path(tmp);j=t/'KeyboardConfigCheck.java';j.write_text(java)
 for cmd in [['javac','--release','8','-cp',str(A/'.tools/android.jar'),'-d',str(t),str(j)],['java','-cp',str(t),'KeyboardConfigCheck']]:
  r=subprocess.run(cmd,capture_output=True,text=True,timeout=30);runs.append(dict(command=cmd,returncode=r.returncode,stdout=r.stdout,stderr=r.stderr));assert r.returncode==0,r.stdout+r.stderr
(H/'checks').mkdir(exist_ok=True);(H/'checks/keyboard-config-checks.json').write_text(json.dumps(dict(passed=True,runs=runs,old_manifest_config_mask='0x480',added_exact_flags='0x30',new_manifest_config_mask='0x4b0',target_observed_old_handles='0x483',target_observed_change='0x30',unmodified_Java_and_reference_assets_resources_exact_parent=True,Activity_preflight_tested_separately=True,real_Android_framework_dispatch_test=False,why='android.jar provides host API stubs; public constants inline; no device/instrumentation authorized',device_access=False),indent=2)+'\n');print(runs[-1]['stdout'].strip())
