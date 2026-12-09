"""Source-only composition; no SDK/APK/device. FW12 BAS is NOT a script alias."""
from pathlib import Path
import hashlib,json,subprocess,tempfile,importlib.util,sys,re
sys.dont_write_bytecode=True
A=Path(__file__).resolve().parents[1];H=A.parents[1];R=Path('/home/bako/ring');P=R/'analysis/android-65-battery-telemetry-bound/candidate-root/android';S='src/com/bako/ringlab';sha=lambda p:hashlib.sha256(p.read_bytes()).hexdigest()
assert 'private static final Release[] RELEASES = {};'in(A/S/'FirmwareImage.java').read_text()
protocol=(A/S/'Protocol.java').read_text();preview=(A/S/'RingPreview.java').read_text();activity=(A/S/'MainActivity.java').read_text()
assert 'RT11C_1.04.28_261130' in protocol and 'RT11C_1.04.29_261130' in protocol and 'setAccessoryPreview' in preview
assert 'placementRecognized && !(accessoryPreview && connected)' in preview
assert 'accessory?"DISPLAY PREVIEW":"LIVE DISPLAY"' in activity
asset=A/'assets/firmware/trial/BENCH_ORIGINAL_CHARGER_BATTERY_ONLY_RT11C_1.04.12_261130.bin';assert sha(asset)=='26ee0ba474b6d0c35f54af5b0ff8f85c6c27626eb7eddaa66afbfc1ddd7c84e9'and asset.stat().st_size==64616
asset25=A/'assets/firmware/trial/EXPERIMENTAL_FIRST_BOOT_RT11C_1.04.25_261130.bin';assert sha(asset25)=='b1f964f13e6fc89db655bb5ca370f2d503f016b39233476c3d7797deeb81a364'
asset28=A/'assets/firmware/trial/EXPERIMENTAL_FIRST_BOOT_RT11C_1.04.28_261130.bin';assert sha(asset28)=='0b62bc47bf86f480040a956688f50962982f75287f44e33d4f92dacf153d315b'
asset29=A/'assets/firmware/trial/EXPERIMENTAL_FIRST_BOOT_RT11C_1.04.29_261130.bin';assert sha(asset29)=='ac5d925fe0992c33ba8207c358c80363849c5495ff5178cb0abc77a943fc4b2d'
assert set((A/'assets/firmware/trial').iterdir())=={asset,asset25,asset28,asset29}
assert(P/'AndroidManifest.xml').read_text().replace('versionCode="65"','versionCode="108"').replace('0.7.38-benchBAT','0.7.81').replace('PWNRing D18 Bench','PWNRing')==(A/'AndroidManifest.xml').read_text()
spec=importlib.util.spec_from_file_location('held65_stage_build',A/'build.py');builder=importlib.util.module_from_spec(spec);spec.loader.exec_module(builder);builder.PAIR_REVIEW_SHA256='UNBOUND'
try:builder.main()
except SystemExit as error:refusal=str(error)
else:raise AssertionError('UNBOUND peer admitted build')
assert 'independent' in refusal
java='''package com.bako.ringlab;import java.nio.file.*;public class BatteryOnly65{public static void main(String[]a)throws Exception{FirmwareImage f=FirmwareImage.parse(Files.readAllBytes(Paths.get(a[0])));String source="RT11C_1.04.11_261130",target="RT11C_1.04.12_261130";if(!f.version.equals(target)||f.length()!=64616||!f.isExternalPowerBenchFor(Protocol.ADDRESS,Protocol.HARDWARE,source)||f.isApprovedFor(Protocol.ADDRESS,Protocol.HARDWARE,source))throw new AssertionError("exact opened route");for(String fw:new String[]{target,"RT11C_1.04.13_261130","RT11C_1.04.15_261130","RT11C_1.04.16_261130","RT11C_1.04.17_261130","RT11C_1.04.18_261130","RT11C_1.04.19_261130","RT11C_1.04.20_261130","RT11C_1.04.21_261130","RT11C_1.04.22_261130","RT11C_1.04.23_261130","RT11C_1.04.24_261130","RT11C_1.04.12_261129"})if(Protocol.supportedDevice(Protocol.HARDWARE,fw)||Protocol.supportsHidArm(fw)||FirmwareImage.experimentalFor(Protocol.ADDRESS,Protocol.HARDWARE,fw)!=null)throw new AssertionError("no new script/source alias");if(!Protocol.textFirmware(Protocol.ACCESSORY_FIRMWARE)||!Protocol.controlsFirmware(Protocol.ACCESSORY_FIRMWARE)||!Protocol.supportedDevice(Protocol.HARDWARE,Protocol.ACCESSORY_FIRMWARE)||!Protocol.supportsHidArm(Protocol.ACCESSORY_FIRMWARE)||FirmwareImage.experimentalFor(Protocol.ADDRESS,Protocol.HARDWARE,Protocol.ACCESSORY_FIRMWARE)!=null||!Protocol.supportsHidArm(source)||f.isExternalPowerBenchFor("XX:XX:XX:XX:XX:XX",Protocol.HARDWARE,source)||f.isExternalPowerBenchFor(Protocol.ADDRESS,"RT11CR_V1.0",source))throw new AssertionError("preserved owner/source boundaries");FirmwareImage.Release r=FirmwareImage.experimentalFor(Protocol.ADDRESS,Protocol.HARDWARE,source);if(r==null||!r.externalPowerBench||r.fragmentBytes!=20||r.dataWithoutResponse)throw new AssertionError("transport lease unchanged");System.out.println("PASS exact11-to12 telemetry and FW28 HID capability with no FW28 self-update alias");}}'''
java=java.replace('externalPowerBench','externalBenchPower')
runs=[]
with tempfile.TemporaryDirectory(prefix='telemetry65-source-')as td:
 p=Path(td);(p/'BatteryOnly65.java').write_text(java)
 for cmd in [['javac','--release','8','-d',td,str(A/S/'Protocol.java'),str(A/S/'FirmwareImage.java'),str(p/'BatteryOnly65.java')],['java','-cp',td,'com.bako.ringlab.BatteryOnly65',str(asset)]]:
  r=subprocess.run(cmd,text=True,capture_output=True,timeout=60);assert not r.returncode,r.stdout+r.stderr;runs.append(dict(command=cmd,returncode=r.returncode,stdout=r.stdout,stderr=r.stderr))
(H/'checks').mkdir(exist_ok=True);(H/'checks/source-composition.json').write_text(json.dumps(dict(passed=True,no12_or13_script_ARM_alias=True,exact_trial_assets=['FW12 bench','FW25','FW28','FW29'],build_refused_before_SDK=refusal,APK_built=False,device_actions=False,runs=runs),indent=2)+'\n');print(runs[-1]['stdout'].strip())
