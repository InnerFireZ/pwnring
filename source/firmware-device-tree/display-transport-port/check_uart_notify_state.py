#!/usr/bin/env python3
"""Check ordinary supplied-token UART metadata; no native callback inference."""
from pathlib import Path
import hashlib
import json
import shutil
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
BASE = HERE.parent
ROOT = BASE.parents[1]


def main():
    compiler = shutil.which('clang'); assert compiler
    includes = [argument for path in (BASE / 'runtime-port', BASE / 'no-display-security', ROOT / 'firmware/mods')
                for argument in ('-I', str(path))]
    with tempfile.TemporaryDirectory(prefix='pwnring-uart-state-') as directory:
        out, obj = Path(directory) / 'test', Path(directory) / 'uart.o'
        common = [compiler, '-DPWNRING_SELECT_STOCK17_GATT_ABI', *includes]
        subprocess.run([*common, '-std=c11', '-Wall', '-Wextra', '-Werror', '-fsanitize=address,undefined',
                        str(HERE / 'uart_notify_state.c'), str(HERE / 'uart_notify_state_test.c'), '-o', str(out)], check=True)
        subprocess.run([str(out)], check=True)
        subprocess.run([*common, '--target=armv6m-none-eabi', '-mcpu=cortex-m0plus', '-mthumb', '-Oz',
                        '-ffreestanding', '-fno-builtin', '-c', str(HERE / 'uart_notify_state.c'), '-o', str(obj)], check=True)
        report = {'host_sanitizers_passed': True, 'arm_compiled': True, 'reserved_bytes': 8, 'address': '20ead4..20eadc',
                  'source_sha256': {name: hashlib.sha256((HERE / name).read_bytes()).hexdigest()
                                    for name in ('uart_notify_state.c', 'uart_notify_state.h', 'uart_notify_state_test.c', Path(__file__).name)},
                  'arm_object_sha256': hashlib.sha256(obj.read_bytes()).hexdigest(),
                  'native_callback_hook_qualified': False, 'native_source_token_provenance_inferred': False,
                  'hardware_tested': False, 'flash_ready': False}
        (HERE / 'uart-notify-state-checks.json').write_text(json.dumps(report, indent=2) + '\n')


if __name__ == '__main__':
    main()
