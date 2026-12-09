#!/usr/bin/env python3
"""Rebuild portable component tests and ARM regressions. No device IO or OTA image."""
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
MODS = ROOT/'firmware/mods'
KIT = ROOT/'analysis/hid-project/next-ring-1.02.03'
NO_DISPLAY = HERE/'no-display-security'
HAL_CHECK = HERE/'platform-port/hal-check'


def run(command):
    result = subprocess.run(list(map(str, command)), cwd=ROOT, capture_output=True, text=True, timeout=45)
    if result.returncode:
        raise RuntimeError(' '.join(map(str, command))+'\n'+result.stdout+result.stderr)
    return result.stdout.strip()


def main():
    compiler = shutil.which('clang')
    if not compiler:
        raise RuntimeError('Existing clang installation required')
    results = []
    with tempfile.TemporaryDirectory(prefix='r11c-components-', dir='/tmp') as directory:
        build = Path(directory)
        java = ROOT/'android'
        classes = ['Protocol', 'TapController', 'NotificationWindow', 'HidScript', 'HidTransfer', 'FirmwareImage', 'FirmwareTransfer', 'FirmwareCatalog']
        sources = [java/'tests/legacy/TapController.java' if name == 'TapController' else java/'src/com/bako/ringlab'/(name+'.java') for name in classes]
        tests = [java/'tests'/(name+'Test.java') for name in classes]
        run(['javac', '-d', build, *sources, *tests])
        for name in classes:
            arguments = [ROOT/'firmware/original'] if name == 'FirmwareImage' else []
            if name == 'FirmwareCatalog':
                arguments = [java/'assets']
            output = run(['java', '-cp', build, name+'Test', *arguments])
            results.append({'name': name+'Test', 'language': 'Java', 'passed': True, 'output': output})
            print(output, flush=True)
        profile = build/'fixture.ohid'
        run(['java', '-cp', build, 'HidScriptTest', profile])
        flags = [compiler, '-std=c11', '-Wall', '-Wextra', '-Werror', '-g', '-O1',
                 '-fsanitize=address,undefined', '-fno-omit-frame-pointer', '-I', MODS]
        suites = [
            ('script_executor', [MODS/'hid_core.c', MODS/'hid_core_test.c'], [profile, build/'500-chars.ohid', build/'max-profile.ohid']),
            ('script_upload', [MODS/'hid_core.c', MODS/'hid_upload.c', MODS/'hid_upload_test.c'], [build/'max-profile.ohid']),
            ('runtime_model', [MODS/'hid_runtime_test.c', MODS/'hid_core.c', MODS/'hid_upload.c', MODS/'security_policy.c'], []),
            ('legacy_security_model', [MODS/'security_policy.c', MODS/'security_policy_test.c'], []),
            ('legacy_security_ports_model', [MODS/'security_ports_test.c'], []),
            ('legacy_device_ports_model', [MODS/'hid_device_test.c'], []),
            ('rtc_clock', [MODS/'hid_clock_test.c'], []),
            ('memory_helpers', [MODS/'hid_libc_test.c'], []),
            ('corrected_pairing_activation', [KIT/'pairing_activation.c', KIT/'pairing_activation_test.c'], []),
            ('corrected_pairing_policy', [KIT/'pairing_activation.c', KIT/'security_policy.c', KIT/'security_policy_test.c'], []),
            ('corrected_pairing_ports_model', [KIT/'security_ports_test.c'], []),
            ('no_display_pairing_activation', [NO_DISPLAY/'pairing_activation.c', NO_DISPLAY/'pairing_activation_test.c'], []),
            ('no_display_pairing_policy', [NO_DISPLAY/'pairing_activation.c', NO_DISPLAY/'security_policy.c', NO_DISPLAY/'security_policy_test.c'], []),
            ('no_display_pairing_ports', [NO_DISPLAY/'security_ports.c', NO_DISPLAY/'security_ports_test.c'], []),
            ('no_display_keyboard_attributes', [NO_DISPLAY/'keyboard_attributes.c', NO_DISPLAY/'keyboard_attributes_test.c'], []),
            ('r11c_hal_enum_staging', [HAL_CHECK/'buffer_stage.c', HAL_CHECK/'buffer_stage_test.c'], []),
        ]
        for name, units, arguments in suites:
            executable = build/name
            includes = ['-I', '/tmp/orbit-r11c-sdk-reference/vendor/realtek/BEE3_SDK_V1.4.1/sdk/inc/bluetooth/profile'] if name == 'no_display_keyboard_attributes' else []
            run([*flags, *includes, *units, '-o', executable])
            output = run([executable, *arguments])
            results.append({'name': name, 'language': 'C', 'passed': True, 'output': output})
            print(output, flush=True)
    for name in ['prepare.py', 'test_compiled_registration.py']:
        arguments = ['--self-test'] if name == 'prepare.py' else []
        result = json.loads(run([sys.executable, HERE/name, *arguments]))
        if name == 'test_compiled_registration.py':
            assert result['passed']
        results.append({'name': name, 'language': 'ARM-emulation', 'passed': True, 'result': result})
        print(name+': PASS', flush=True)
    tracked = list(MODS.glob('*.c'))+list(MODS.glob('*.h'))+list(KIT.glob('*.c'))+list(KIT.glob('*.h'))+list(NO_DISPLAY.glob('*.c'))+list(NO_DISPLAY.glob('*.h'))+list(HAL_CHECK.glob('*.c'))+list(HAL_CHECK.glob('*.h'))+sources+tests+list(HERE.glob('*.py'))+list((java/'assets/firmware/reference').glob('*.bin'))
    report = {'checked_at_utc': datetime.now(timezone.utc).isoformat(), 'checks': results,
              'sources_sha256': {str(p.relative_to(ROOT)): hashlib.sha256(p.read_bytes()).hexdigest() for p in tracked},
              'sanitizers': ['address', 'undefined'], 'all_passed': True,
              'scope': 'Portable/model components and bounded ARM regressions; R11C ROM bindings, full boot, radio, display, charging and recovery are not validated.',
              'firmware_images_created': False, 'hardware_tested': False, 'flash_ready': False}
    (HERE/'all-offline-checks.json').write_text(json.dumps(report, indent=2)+'\n')


if __name__ == '__main__':
    main()
