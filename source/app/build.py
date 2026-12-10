#!/usr/bin/env python3
"""Build the native ORBIT APK using the checksum-verified local Google tools."""
from pathlib import Path
import argparse,hashlib,json,os,re,shutil,subprocess,zipfile
import xml.etree.ElementTree as ET
ROOT=Path(__file__).resolve().parent
TOOLS=ROOT/'.tools'
BUILD=ROOT/'build'
DIST=ROOT/'dist'
USER_BETAS={}
STOCK_VERSION='RT11C_1.00.17_251215'
STOCK_SHA256='2d0f480efde36a17bdd1896020fff2a4f2b3105da72077b1d0b9664a29aaf1c2'
CHARGE_FIX_VERSION='RT11C_1.04.46_261206'
CHARGE_FIX_SHA256='f46fa1b09e9497b14da90d8f8d9707a43ac75e54c1690e1ce3c5092966624ac4'
ONE_SHOT_VERSION='RT11C_1.04.47_261206'
ONE_SHOT_SHA256='746248cb05b57aa5518d7572f61835d614834c393072e2985bcf20e2463a0b71'
DISPLAY_FIX_VERSION='RT11C_1.04.48_261208'
DISPLAY_FIX_SHA256='a05e1c877f267d561ec5e818367c04d5d12f25041cbaa64a21e0716b0bc87ed2'
WAIT_FIX_VERSION='RT11C_1.04.49_261208'
WAIT_FIX_SHA256='ab9a01d57e8338e92a62f8882171590e9e42ea1f5286494390f6de83c8feddf0'
FLIP_VERSION='RT11C_1.04.50_261209'
FLIP_SHA256='c1bdc60fab958fc6167592691db911583b5763c8f5fb0d4cba467779e2b3b0f7'
FLIP51_VERSION='RT11C_1.04.51_261210'
FLIP51_SHA256='9700db9ca08e04e4788c31d655b10ae84841eae0751b3bbe723f1d502a322e5a'

def run(*args):
    subprocess.run([str(x) for x in args],check=True,cwd=ROOT)

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--public-variant',action='store_true',help='GitHub build: Protect+ integration removed, missed-call red alert kept')
    a=parser.parse_args()
    for version,digest in USER_BETAS.items():
        beta=ROOT/'assets/firmware/trial'/('EXPERIMENTAL_FIRST_BOOT_'+version+'.bin')
        if not beta.is_file() or hashlib.sha256(beta.read_bytes()).hexdigest()!=digest:
            raise SystemExit('Exact '+version+' beta is not bound; no APK build permitted')
    stock=ROOT/'assets/firmware/reference'/('REFERENCE_ONLY_'+STOCK_VERSION+'.bin')
    if not stock.is_file() or hashlib.sha256(stock.read_bytes()).hexdigest()!=STOCK_SHA256:
        raise SystemExit('Exact latest stock firmware is not bound; no APK build permitted')
    chargeFix=ROOT/'assets/firmware/releases'/(CHARGE_FIX_VERSION+'.bin')
    if not chargeFix.is_file() or chargeFix.stat().st_size!=61816 or hashlib.sha256(chargeFix.read_bytes()).hexdigest()!=CHARGE_FIX_SHA256:
        raise SystemExit('Exact PWNRing FW46 charge-fix release is not bound; no APK build permitted')
    oneShot=ROOT/'assets/firmware/releases'/(ONE_SHOT_VERSION+'.bin')
    if not oneShot.is_file() or oneShot.stat().st_size!=61864 or hashlib.sha256(oneShot.read_bytes()).hexdigest()!=ONE_SHOT_SHA256:
        raise SystemExit('Exact PWNRing FW47 one-shot release is not bound; no APK build permitted')
    displayFix=ROOT/'assets/firmware/releases'/(DISPLAY_FIX_VERSION+'.bin')
    if not displayFix.is_file() or displayFix.stat().st_size!=61976 or hashlib.sha256(displayFix.read_bytes()).hexdigest()!=DISPLAY_FIX_SHA256:
        raise SystemExit('Exact PWNRing FW48 display-fix release is not bound; no APK build permitted')
    waitFix=ROOT/'assets/firmware/releases'/(WAIT_FIX_VERSION+'.bin')
    if not waitFix.is_file() or waitFix.stat().st_size!=62200 or hashlib.sha256(waitFix.read_bytes()).hexdigest()!=WAIT_FIX_SHA256:
        raise SystemExit('Exact PWNRing FW49 wait-exit safety release is not bound; no APK build permitted')
    flipRelease=ROOT/'assets/firmware/releases'/(FLIP_VERSION+'.bin')
    if not flipRelease.is_file() or flipRelease.stat().st_size!=62272 or hashlib.sha256(flipRelease.read_bytes()).hexdigest()!=FLIP_SHA256:
        raise SystemExit('Exact PWNRing FW50 flip release is not bound; no APK build permitted')
    flip51Release=ROOT/'assets/firmware/releases'/(FLIP51_VERSION+'.bin')
    if not flip51Release.is_file() or flip51Release.stat().st_size!=62280 or hashlib.sha256(flip51Release.read_bytes()).hexdigest()!=FLIP51_SHA256:
        raise SystemExit('Exact PWNRing FW51 flip-gate release is not bound; no APK build permitted')
    for asset in (ROOT/'assets/firmware').rglob('*.bin'):
        if asset in (chargeFix,oneShot,displayFix): continue  # sha+size-pinned releases bound above; scan guards stray assets only
        data=asset.read_bytes()
        if re.search(rb'R11C_[0-9A-Fa-f]{4}',data) or bytes.fromhex('041333473130') in data:
            raise SystemExit('Device-specific firmware asset is forbidden: '+str(asset))
    for name in ('android.jar','aapt2','d8.jar','apksigner.jar','zipalign'):
        if not (TOOLS/name).is_file():raise SystemExit('Missing official SDK component: '+name)
    BUILD.mkdir(exist_ok=True);DIST.mkdir(exist_ok=True)
    for name in ('classes','dex','generated','tests'):
        path=BUILD/name
        if path.exists():shutil.rmtree(path)
        path.mkdir()
    run(TOOLS/'aapt2','compile','--dir',ROOT/'res','-o',BUILD/'resources.zip')
    run(TOOLS/'aapt2','link','-o',BUILD/'unsigned.apk','-I',TOOLS/'android.jar','--manifest',ROOT/'AndroidManifest.xml','--java',BUILD/'generated','-A',ROOT/'assets',BUILD/'resources.zip')
    src=ROOT/'src'
    if a.public_variant:
        # shortcut: blanked static finals inline as "" and D8 drops the dead Protect+ branch; keep both strings out of the public dex.
        pub=BUILD/'src-public'
        if pub.exists():shutil.rmtree(pub)
        shutil.copytree(ROOT/'src',pub)
        proto=pub/'com/bako/ringlab/Protocol.java'
        text=proto.read_text()
        for const in ('PROTECT_PACKAGE = "com.bako.wristlock"','PROTECT_MONITOR_CHANNEL = "wristlock_monitor"'):
            assert const in text
            text=text.replace(const,const.split(' = ')[0]+' = ""')
        proto.write_text(text)
        main=pub/'com/bako/ringlab/MainActivity.java'
        text=main.read_text()
        for old,new in (('Red: Protect+ alerts or missed calls. Protect+ monitoring status is ignored.','Red: missed calls.'),('"Protect+ / missed call"','"missed call"')):
            assert old in text
            text=text.replace(old,new)
        main.write_text(text)
        src=pub
    sources=sorted(src.rglob('*.java'))+sorted((BUILD/'generated').rglob('*.java'))
    run('javac','--release','8','-classpath',TOOLS/'android.jar','-d',BUILD/'classes',*sources)
    run('jar','cf',BUILD/'classes.jar','-C',BUILD/'classes','.')
    run('java','-cp',TOOLS/'d8.jar','com.android.tools.r8.D8','--min-api','26','--lib',TOOLS/'android.jar','--output',BUILD/'dex',BUILD/'classes.jar')
    with zipfile.ZipFile(BUILD/'unsigned.apk','a',compression=zipfile.ZIP_DEFLATED) as apk:
        for dex in sorted((BUILD/'dex').glob('*.dex')):apk.write(dex,dex.name)
    run(TOOLS/'zipalign','-f','4',BUILD/'unsigned.apk',BUILD/'aligned.apk')
    keys=Path('/home/bako/ring/android/.keys')
    key=keys/'orbit-debug.p12'
    if not key.is_file():raise SystemExit('Existing local signing key required; no key generation')
    apk=DIST/'orbit-ring.apk'
    run('java','-jar',TOOLS/'apksigner.jar','sign','--ks',key,'--ks-key-alias','orbit','--ks-pass','pass:android','--key-pass','pass:android','--out',apk,BUILD/'aligned.apk')
    run('java','-jar',TOOLS/'apksigner.jar','verify','--verbose',apk)
    run('javac','-d',BUILD/'tests',ROOT/'src/com/bako/ringlab/Protocol.java',ROOT/'tests/legacy/TapController.java',ROOT/'src/com/bako/ringlab/NotificationWindow.java',ROOT/'tests/ProtocolTest.java',ROOT/'tests/TapControllerTest.java',ROOT/'tests/NotificationWindowTest.java')
    run('java','-cp',BUILD/'tests','ProtocolTest')
    run('java','-cp',BUILD/'tests','TapControllerTest')
    run('java','-cp',BUILD/'tests','NotificationWindowTest')
    run('javac','-classpath',BUILD/'tests','-d',BUILD/'tests',ROOT/'src/com/bako/ringlab/HidScript.java',ROOT/'src/com/bako/ringlab/HidTransfer.java',ROOT/'tests/HidScriptTest.java',ROOT/'tests/HidTransferTest.java')
    run('java','-cp',BUILD/'tests','HidScriptTest')
    run('java','-cp',BUILD/'tests','HidTransferTest')
    run('python3',ROOT/'tests/test_hid_service.py')
    run('javac','--release','8','-classpath',BUILD/'tests','-d',BUILD/'tests',ROOT/'src/com/bako/ringlab/FirmwareImage.java',ROOT/'src/com/bako/ringlab/FirmwareTransfer.java',ROOT/'src/com/bako/ringlab/FirmwareCatalog.java',ROOT/'tests/FirmwareImageTest.java',ROOT/'tests/FirmwareTransferTest.java',ROOT/'tests/FirmwareCatalogTest.java')
    run('java','-cp',BUILD/'tests','FirmwareImageTest',ROOT.parent/'firmware/original')
    run('java','-cp',BUILD/'tests','FirmwareTransferTest')
    run('java','-cp',BUILD/'tests','com.bako.ringlab.FirmwareCatalogTest',ROOT/'assets')
    run('python3',ROOT/'tests/test_ring_preview_touch.py')
    run('python3',ROOT/'tests/test_preview_touch_trace.py')
    run('python3',ROOT/'tests/test_ring_pattern_model.py')
    run('python3',ROOT/'tests/test_notification_privacy.py')
    run('python3',ROOT/'tests/test_text_led_service.py')
    run('python3',ROOT/'tests/test_text_controls.py')
    run('python3',ROOT/'tests/test_hid_arm.py')
    run('python3',ROOT/'tests/test_hid_handoff_wording.py')
    run('python3',ROOT/'tests/test_hid_auto_return.py')
    run('python3',ROOT/'tests/test_reboot_control.py')
    run('python3',ROOT/'tests/test_clock_service.py')
    run('python3',ROOT/'tests/test_battery_service.py')
    run('python3',ROOT/'tests/test_accessory_ui.py')
    run('python3',ROOT/'tests/test_bas_fallback.py')
    run('python3',ROOT/'tests/test_setup_handoff.py')
    run('python3',ROOT/'tests/test_firmware_setup_flow.py')
    run("python3",ROOT/"tests/test_ble_identity.py")
    run('python3',ROOT/'tests/test_firmware_image_integrity.py')
    run('javac','--release','8','-d',BUILD/'tests',ROOT/'src/com/bako/ringlab/PlacementPulse.java',ROOT/'tests/PlacementPulseTest.java')
    run('java','-cp',BUILD/'tests','PlacementPulseTest')
    assets=sorted(p for p in (ROOT/'assets').rglob('*') if p.is_file())
    with zipfile.ZipFile(apk) as archive:
        assert archive.read('classes.dex')==(BUILD/'dex/classes.dex').read_bytes(), 'APK does not contain current bytecode'
        assert b'TapController' not in archive.read('classes.dex'), 'Removed motion controller must not be packaged'
        assert b'PlacementController' not in archive.read('classes.dex'), 'Removed remote placement controller must not be packaged'
        for asset in assets:
            assert archive.read('assets/'+str(asset.relative_to(ROOT/'assets')))==asset.read_bytes(), 'Bundled firmware reference differs'
    manifest=ET.parse(ROOT/'AndroidManifest.xml').getroot()
    report={
        'apk':str(apk),'bytes':apk.stat().st_size,'sha256':hashlib.sha256(apk.read_bytes()).hexdigest(),
        'package':'com.bako.ringlab','min_sdk':26,'target_sdk':35,'signature_verified':True,'installed':False,
        'version_name':manifest.attrib['{http://schemas.android.com/apk/res/android}versionName'],
        'version_code':int(manifest.attrib['{http://schemas.android.com/apk/res/android}versionCode']),
        'source_sha256':{str(p.relative_to(ROOT)):hashlib.sha256(p.read_bytes()).hexdigest() for p in sources+[ROOT/'AndroidManifest.xml']+sorted((ROOT/'res').rglob('*.xml'))},
        'bundled_firmware':{
            ONE_SHOT_VERSION:{'sha256':ONE_SHOT_SHA256,'role':'pwnring_one_shot_hid_exit_release'},
            DISPLAY_FIX_VERSION:{'sha256':DISPLAY_FIX_SHA256,'role':'pwnring_display_wire_fix_release'},
            CHARGE_FIX_VERSION:{'sha256':CHARGE_FIX_SHA256,'role':'pwnring_charge_fix_release'},
            STOCK_VERSION:{'sha256':STOCK_SHA256,'role':'latest_original'},
        },
        'selection':{'saved_address_required':True,'hardcoded_address':False,'exact_live_address_bound_per_transfer':True},
        'firmware_menu_choices':2,'automatic_flash':False,'explicit_confirmation_required':True,
        'production_approved':False,'flash_ready':False,'replacement_ring_hardware_verified':False,
        'self_tests':'passed',
    }
    report['public_variant']=a.public_variant
    (DIST/'build-report.json').write_text(json.dumps(report,indent=2)+'\n')
    shutil.copy2(apk,DIST/(('pwnring-public-' if a.public_variant else 'pwnring-')+report['version_name']+'.apk'))
    print(json.dumps(report,indent=2))

if __name__=='__main__':main()
