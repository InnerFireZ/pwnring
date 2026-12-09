#!/usr/bin/env python3
"""Run compiled registration against occupied stock RAM. No ring access or OTA image."""
import hashlib
import io
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

from elftools.elf.elffile import ELFFile
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_MODE_MCLASS, UC_HOOK_CODE
from unicorn.arm_const import UC_ARM_REG_R0, UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_SP

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
MODS = ROOT/'firmware/mods'
LLD = ROOT/'analysis/hid-project/tools/lld/usr/lib/llvm-21/bin/ld.lld'
sys.path.insert(0, str(MODS))
from build_hid_firmware import check_cpu


def main():
    compiler = shutil.which('clang')
    assert compiler and LLD.is_file(), 'Existing ARM compiler/linker required'
    flags = ['--target=arm-none-eabi', '-mcpu=cortex-m0plus', '-mthumb',
             '-mfloat-abi=soft', '-mfpu=none', '-std=c99', '-Oz', '-ffreestanding',
             '-fno-builtin', '-fno-stack-protector', '-fno-jump-tables',
             '-ffunction-sections', '-fdata-sections', '-I', str(MODS)]
    with tempfile.TemporaryDirectory(prefix='r11c-register-', dir='/tmp') as directory:
        build = Path(directory)
        stub = build/'ports.c'
        stub.write_text('#include "hid_runtime.h"\n'
                        'void sec_init(struct sec_state *s){(void)s;}\n'
                        'uint8_t orbit_keyboard_register(void *p){(void)p;return 255;}\n')
        objects = []
        for source in [MODS/'hid_runtime.c', stub]:
            target = build/(source.stem+'.o')
            subprocess.run([compiler, *flags, '-c', str(source), '-o', str(target)], check=True, timeout=30)
            objects.append(target)
        output = build/'registration.elf'
        subprocess.run([str(LLD), '--gc-sections', '--entry=qring_hid_register',
                        '-Ttext=0x848d48', *map(str, objects), '-o', str(output)], check=True, timeout=30)
        code = output.read_bytes()
        _, cpu_check = check_cpu(code, output, [{'symbol': 'qring_hid_register'}])
    elf = ELFFile(io.BytesIO(code))
    symbols = {s.name: int(s['st_value']) & ~1 for s in elf.get_section_by_name('.symtab').iter_symbols()}
    forbidden = {0x838ce8: 'stock_allocator', symbols['sec_init']: 'security_reconfiguration',
                 symbols['orbit_keyboard_register']: 'service_registration'}
    results = []
    for name, initial in [('stock_uart_callback', 0x82d029),
                          ('r11c_callback_value_fixture', 0x82d065),
                          ('unknown_stock_value', 0x1234), ('invalid_tag', 0xffffffff)]:
        cpu = Uc(UC_ARCH_ARM, UC_MODE_THUMB | UC_MODE_MCLASS)
        cpu.mem_map(0, 0x40000)
        cpu.mem_map(0x800000, 0x80000)
        cpu.mem_map(0x200000, 0x20000)
        cpu.mem_write(0x200000, b'\xa5'*0x20000)
        for segment in elf.iter_segments():
            if segment['p_type'] == 'PT_LOAD':
                address = int(segment['p_vaddr'])
                assert any(low <= address <= address+int(segment['p_memsz']) <= high
                           for low, high in [(0, 0x40000), (0x800000, 0x880000)])
                cpu.mem_write(address, segment.data())
        cpu.mem_write(0x209e84, initial.to_bytes(4, 'little'))
        before = bytes(cpu.mem_read(0x209e70, 0x30))
        calls = []

        def hook(emu, address, size, ignored):
            if address in forbidden:
                calls.append(forbidden[address]); emu.emu_stop()
            elif address == 0x1000:
                emu.emu_stop()

        cpu.hook_add(UC_HOOK_CODE, hook)
        cpu.reg_write(UC_ARM_REG_SP, 0x203000)
        cpu.reg_write(UC_ARM_REG_LR, 0x1001)
        cpu.reg_write(UC_ARM_REG_R0, 0)
        cpu.emu_start(symbols['qring_hid_register'] | 1, 0x1000, count=3000)
        preserved = before == bytes(cpu.mem_read(0x209e70, 0x30))
        returned = cpu.reg_read(UC_ARM_REG_PC) == 0x1000 and cpu.reg_read(UC_ARM_REG_R0) == 255
        results.append({'case': name, 'initial_slot': hex(initial), 'slot_and_neighbors_preserved': preserved,
                        'keyboard_disabled': returned, 'unexpected_calls': calls,
                        'passed': preserved and returned and not calls})
    report = {'source_sha256': hashlib.sha256((MODS/'hid_runtime.c').read_bytes()).hexdigest(),
              'compiled_elf_sha256': hashlib.sha256(code).hexdigest(), 'cpu_compile_target': 'cortex-m0plus',
              'instruction_audit': cpu_check,
              'cases': results, 'passed': all(r['passed'] for r in results),
              'scope': 'Actual ARM registration code; allocator/security/service stubs are forbidden to execute. This is not full boot or radio testing.',
              'r11c_memory_binding_verified': False, 'firmware_images_created': False}
    (HERE/'compiled-registration-checks.json').write_text(json.dumps(report, indent=2)+'\n')
    print(json.dumps(report, indent=2))
    return 0 if report['passed'] else 1


if __name__ == '__main__':
    sys.exit(main())
