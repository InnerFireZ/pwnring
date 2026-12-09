#!/usr/bin/env python3
"""Offline no-display policy checks and an unbound M0 relocatable object. No device IO."""
from datetime import datetime, timezone
import hashlib
import io
import json
from pathlib import Path
import re
import runpy
import shutil
import subprocess
import tempfile

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_MCLASS
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
ORIGINAL = ROOT/'analysis/hid-project/next-ring-1.02.03'
LLD = ROOT/'analysis/hid-project/tools/lld/usr/lib/llvm-21/bin/ld.lld'
SDK_GATT = Path('/tmp/orbit-r11c-sdk-reference/vendor/realtek/BEE3_SDK_V1.4.1/sdk/inc/bluetooth/profile')


def run(args):
    result = subprocess.run(list(map(str, args)), capture_output=True, text=True, timeout=45)
    if result.returncode:
        raise RuntimeError(result.stdout+result.stderr)
    return result.stdout.strip()


def audit(path):
    raw = path.read_bytes()
    elf = ELFFile(io.BytesIO(raw))
    assert elf['e_type'] == 'ET_REL' and elf['e_machine'] == 'EM_ARM'
    attributes = run(['readelf', '-A', path])
    assert re.search(r'Tag_CPU_arch:\s+v6S-M\b', attributes)
    assert re.search(r'Tag_THUMB_ISA_use:\s+Thumb-1\b', attributes)
    symbols = list(elf.get_section_by_name('.symtab').iter_symbols())
    unresolved = sorted(s.name for s in symbols if s.name and s['st_shndx'] == 'SHN_UNDEF')
    expected = ['sec_hal_bond_set', 'sec_hal_gap_set', 'sec_hal_get_level', 'sec_hal_link_context',
                'sec_hal_pair_reply', 'sec_hal_resolved_identity', 'sec_port_apply_pairable', 'sec_port_authenticate']
    assert unresolved == expected, unresolved
    decoder = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
    checked = allocated = 0
    for index, section in enumerate(elf.iter_sections()):
        flags, size = int(section['sh_flags']), int(section['sh_size'])
        if flags & 2:
            allocated += size
            assert not (flags & 1 and size), 'Writable allocated section: '+section.name
        if not (flags & 4 and size):
            continue
        mappings = sorted({(int(s['st_value']) & ~1, s.name.split('.')[0]) for s in symbols
                           if s['st_shndx'] == index and re.match(r'^\$[td](?:\.|$)', s.name)})
        assert mappings and mappings[0] == (0, '$t'), (section.name, mappings)
        for offset, (start, kind) in enumerate(mappings):
            end = mappings[offset+1][0] if offset+1 < len(mappings) else size
            assert 0 <= start < end <= size
            if kind != '$t':
                continue
            code = section.data()[start:end]
            instructions = list(decoder.disasm(code, start))
            assert sum(i.size for i in instructions) == len(code), section.name
            for instruction in instructions:
                assert not instruction.mnemonic.startswith('it') and instruction.mnemonic not in ('cbz', 'cbnz')
                assert instruction.size == 2 or instruction.mnemonic == 'bl', (instruction.mnemonic, instruction.op_str)
            checked += len(instructions)
    assert checked
    return {'format': 'ARM relocatable object; not a firmware image', 'allocated_bytes': allocated,
            'instructions_checked': checked, 'cpu_attributes': attributes, 'unbound_symbols': unresolved,
            'writable_allocated_sections': False, 'state_bytes_arm': 84, 'activation_state_bytes_arm': 20}


def main():
    compiler = shutil.which('clang')
    assert compiler and LLD.is_file() and (SDK_GATT/'gatt.h').is_file()
    for name in ['pairing_activation.c', 'pairing_activation.h', 'pairing_activation_test.c']:
        assert (HERE/name).read_bytes() == (ORIGINAL/name).read_bytes(), name
    checks = []
    with tempfile.TemporaryDirectory(prefix='pwnring-displayless-', dir='/tmp') as temporary:
        directory = Path(temporary)
        for name, sources in [
                ('activation', ['pairing_activation.c', 'pairing_activation_test.c']),
                ('policy', ['pairing_activation.c', 'security_policy.c', 'security_policy_test.c']),
                ('ports', ['security_ports.c', 'security_ports_test.c']),
                ('keyboard_attributes', ['keyboard_attributes.c', 'keyboard_attributes_test.c'])]:
            output = directory/name
            run([compiler, '-std=c11', '-Wall', '-Wextra', '-Werror', '-g', '-O1',
                 '-fsanitize=address,undefined', '-fno-omit-frame-pointer', '-I', SDK_GATT,
                 *[HERE/s for s in sources], '-o', output])
            result = run([output]);print(result, flush=True)
            checks.append({'name': name, 'passed': True, 'output': result})
    build = HERE/'build';build.mkdir(exist_ok=True)
    flags = [compiler, '--target=arm-none-eabi', '-mcpu=cortex-m0plus', '-mthumb', '-mfloat-abi=soft',
             '-mfpu=none', '-std=c11', '-Oz', '-ffreestanding', '-fno-builtin', '-fno-stack-protector',
             '-fno-jump-tables', '-fno-unwind-tables', '-fno-asynchronous-unwind-tables',
             '-ffunction-sections', '-fdata-sections', '-Wall', '-Wextra', '-Werror', '-I', HERE]
    layout = build/'layout.c'
    layout.write_text('#include "security_policy.h"\n_Static_assert(sizeof(struct sec_state)==84,"State size");\n'
                      '_Static_assert(sizeof(struct pair_activation)==20,"Activation size");\n')
    objects = []
    for source in [HERE/'pairing_activation.c', HERE/'security_policy.c', HERE/'security_ports.c', layout]:
        output = build/(source.stem+'.o');run([*flags, '-c', source, '-o', output]);objects.append(output)
    partial = build/'no-display-security-m0.o';run([LLD, '-r', *objects, '-o', partial])
    result = audit(partial)
    attributes = build/'keyboard-attributes-m0.o'
    run([*flags, '-I', SDK_GATT, '-c', HERE/'keyboard_attributes.c', '-o', attributes])
    elf = ELFFile(io.BytesIO(attributes.read_bytes()))
    assert elf['e_type'] == 'ET_REL' and elf['e_machine'] == 'EM_ARM'
    allocated = 0
    for section in elf.iter_sections():
        bits, size = int(section['sh_flags']), int(section['sh_size'])
        if bits & 2:
            allocated += size
            assert not (bits & 1 and size), 'Writable keyboard attribute data'
        assert not (bits & 4 and size), 'Unexpected keyboard attribute executable code'
    symbols = {s.name: s for s in elf.get_section_by_name('.symtab').iter_symbols() if s.name}
    assert not any(s['st_shndx'] == 'SHN_UNDEF' for s in symbols.values())
    def data(name):
        symbol = symbols[name];section = elf.get_section(symbol['st_shndx'])
        start, size = int(symbol['st_value']), int(symbol['st_size'])
        return section.data()[start:start+size]
    report_map, schema = data('pwn_keyboard_map'), data('pwn_keyboard_schema')
    parse_inputs = runpy.run_path(str(ROOT/'analysis/hid-project/keyboard-port/build_assets.py'))['inputs']
    assert len(report_map) == 45 and parse_inputs(report_map) == {5: 64}
    assert len(schema) == 77 and [schema[index*7+6] for index in [6, 8, 9]] == [0x80, 8, 0x88]
    assert allocated == 122
    attribute_check = {'object': str(attributes.relative_to(ROOT)),
                       'sha256': hashlib.sha256(attributes.read_bytes()).hexdigest(),
                       'read_only_bytes': allocated, 'executable_bytes': 0, 'unbound_symbols': [],
                       'report_map_bytes': len(report_map), 'report_input_bits': parse_inputs(report_map),
                       'permissions': {'control_write': '0x80', 'input_read': '0x08', 'cccd': '0x88'},
                       'sdk_gatt_header_sha256': hashlib.sha256((SDK_GATT/'gatt.h').read_bytes()).hexdigest(),
                       'legacy_assets_sha256': hashlib.sha256((ROOT/'firmware/mods/keyboard_assets.h').read_bytes()).hexdigest(),
                       'actual_server_permission_behavior_verified': False}
    tracked = sorted([*HERE.glob('*.c'), *HERE.glob('*.h'), HERE/'prepare.py', HERE/'README.md'])
    report = {'checked_at_utc': datetime.now(timezone.utc).isoformat(), 'checks': checks,
              'source_sha256': {str(p.relative_to(ROOT)): hashlib.sha256(p.read_bytes()).hexdigest() for p in tracked},
              'sanitizers': ['address', 'undefined'], 'arm_partial_link': result,
              'keyboard_attributes': attribute_check,
              'object_path': str(partial.relative_to(ROOT)), 'object_sha256': hashlib.sha256(partial.read_bytes()).hexdigest(),
              'original_activation_files_unchanged': True, 'numeric_display_used': False,
              'production_integrated': False, 'hardware_tested': False, 'firmware_image_created': False, 'flash_ready': False}
    assert not list(HERE.rglob('*.bin')) and not list(HERE.rglob('*.elf'))
    (HERE/'release-status.json').write_text(json.dumps(report, indent=2)+'\n')
    print(json.dumps({'checks_passed': len(checks), 'arm_partial_link': result, 'keyboard_attributes': attribute_check,
                      'object_sha256': report['object_sha256'], 'flash_ready': False}, indent=2))


if __name__ == '__main__':
    main()
