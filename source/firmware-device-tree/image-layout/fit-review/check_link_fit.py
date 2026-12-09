#!/usr/bin/env python3
"""Read-only production snapshot: bounded GC/alignment/safe-ICF link comparison."""
from pathlib import Path
import hashlib
import io
import json
import re
import subprocess

from elftools.elf.elffile import ELFFile
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_MODE_MCLASS
from unicorn.arm_const import UC_ARM_REG_R0, UC_ARM_REG_SP, UC_ARM_REG_LR, UC_ARM_REG_PC

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]
LINKER = ROOT / 'analysis/hid-project/tools/lld/usr/lib/llvm-21/bin/ld.lld'
ROOTS = ['qring_hid_register', 'pwn_uart_write', 'pwn_ota_write', 'qring_command_produce',
         'qring_gap_produce', 'qring_button_produce', 'qring_signal_produce', 'qring_keyboard_produce',
         'qring_runtime_lifecycle_produce', 'qring_runtime_dispatch_queued',
         'pwn_private_initialize', 'pwn_stock17_ram_initialize', 'pwn_stock17_app_io']


def elf(data):
    return ELFFile(io.BytesIO(data))


def getters(data):
    program = elf(data)
    symbols = {s.name: int(s['st_value']) for s in program.get_section_by_name('.symtab').iter_symbols()}
    cpu = Uc(UC_ARCH_ARM, UC_MODE_THUMB | UC_MODE_MCLASS)
    cpu.mem_map(0, 0x10000); cpu.mem_map(0x200000, 0x20000); cpu.mem_map(0x850000, 0x10000)
    for section in program.iter_sections():
        if int(section['sh_flags']) & 2 and section['sh_type'] != 'SHT_NOBITS':
            cpu.mem_write(int(section['sh_addr']), section.data())
    count = 0
    for on, off in [(0, 0), (1, 255), (255, 1)]:
        cpu.mem_write(0x20dbc3, bytes([on, off]))
        for name, expected in [('runtime_brightness_on', on), ('runtime_brightness_off', off)]:
            cpu.reg_write(UC_ARM_REG_SP, 0x203000); cpu.reg_write(UC_ARM_REG_LR, 0x1001)
            cpu.emu_start(symbols[name] | 1, 0x1000, count=100)
            assert cpu.reg_read(UC_ARM_REG_PC) == 0x1000
            assert cpu.reg_read(UC_ARM_REG_R0) == expected
            assert cpu.reg_read(UC_ARM_REG_SP) == 0x203000
            count += 1
    return count


def main():
    snapshot = (HERE / 'production-snapshot.o').read_bytes()
    prior = json.loads((HERE / 'snapshot.json').read_text())
    assert hashlib.sha256(snapshot).hexdigest() == prior['object_sha256']
    source = elf(snapshot)
    input_flash = {section.name: (index, section) for index, section in enumerate(source.iter_sections())
                   if int(section['sh_flags']) & 2 and section['sh_type'] != 'SHT_NOBITS' and int(section['sh_size'])}
    relocations = {index: [] for index, _ in input_flash.values()}
    symbol_table = source.get_section_by_name('.symtab')
    for section in source.iter_sections():
        if section['sh_type'] not in ('SHT_REL', 'SHT_RELA') or int(section['sh_info']) not in relocations:
            continue
        for relocation in section.iter_relocations():
            assert int(relocation['r_info_type']) in (2, 10, 30), relocation
            symbol = symbol_table.get_symbol(int(relocation['r_info_sym']))
            relocations[int(section['sh_info'])].append((int(relocation['r_offset']), int(relocation['r_info_type']), symbol.name))
    groups = {}
    for name, (index, section) in input_flash.items():
        key = (section.data(), tuple(relocations[index]), int(section['sh_flags']), int(section['sh_addralign']))
        groups.setdefault(key, []).append(name)
    duplicates = [names for names in groups.values() if len(names) > 1]
    undefined = sorted(s.name for s in source.get_section_by_name('.symtab').iter_symbols()
                       if s.name and s['st_shndx'] == 'SHN_UNDEF')
    definitions = [f'--defsym={name}={0x90001 + index * 0x1000:#x}' for index, name in enumerate(undefined)]
    script = '''ENTRY(qring_hid_register)
SECTIONS {
  .text 0x850000 : { *(.text .text.*) }
  .rodata : { *(.rodata .rodata.*) }
  .bss 0x20e87c (NOLOAD) : { *(.bss .bss.*) }
  /DISCARD/ : { *(.ARM.exidx*) *(.ARM.extab*) }
}
'''
    (HERE / 'review.ld').write_text(script)
    runs = {}
    original_symbols = None
    for name, options in [('baseline', []), ('aligned', ['--sort-section=alignment']),
                          ('safe-icf', ['--icf=safe', '--print-icf-sections']),
                          ('aligned-safe-icf', ['--sort-section=alignment', '--icf=safe', '--print-icf-sections'])]:
        output = HERE / f'{name}.elf'; mapfile = HERE / f'{name}.map'
        command = [str(LINKER), '--gc-sections', '--print-gc-sections', *options,
                   *[f'--undefined={root}' for root in ROOTS], *definitions,
                   '-T', str(HERE / 'review.ld'), f'-Map={mapfile}', str(HERE / 'production-snapshot.o'), '-o', str(output)]
        result = subprocess.run(command, capture_output=True, text=True, check=True)
        (HERE / f'{name}.log').write_text(result.stdout + result.stderr)
        program = elf(output.read_bytes())
        sections = [s for s in program.iter_sections() if int(s['sh_flags']) & 2 and int(s['sh_size'])]
        flash = [s for s in sections if s['sh_type'] != 'SHT_NOBITS']
        low = min(int(s['sh_addr']) for s in flash); high = max(int(s['sh_addr']) + int(s['sh_size']) for s in flash)
        bss = program.get_section_by_name('.bss')
        assert int(bss['sh_addr']) == 0x20e87c and int(bss['sh_size']) == 600
        symbols = {s.name for s in program.get_section_by_name('.symtab').iter_symbols()
                   if s.name and not s.name.startswith('$') and s['st_info']['type'] == 'STT_FUNC'}
        assert set(ROOTS) <= symbols
        if original_symbols is None:
            original_symbols = symbols
        assert symbols == original_symbols
        inputs = []
        for line in mapfile.read_text().splitlines():
            match = re.match(r'\s*([0-9a-f]+)\s+([0-9a-f]+)\s+([0-9a-f]+)\s+(\d+)\s+(?:.*production-snapshot\.o|<internal>):\(([^)]+)\)\s*$', line)
            if match and match[5] in input_flash:
                inputs.append({'address': int(match[1], 16), 'bytes': int(match[3], 16), 'alignment': int(match[4]), 'name': match[5]})
        assert inputs
        assert all(row['address'] % row['alignment'] == 0 for row in inputs)
        assert {row['name'] for row in inputs} == set(input_flash)
        for row in inputs:
            index, section = input_flash[row['name']]
            assert row['bytes'] == int(section['sh_size'])
            output_section = next(s for s in flash if int(s['sh_addr']) <= row['address'] and
                                  row['address'] + row['bytes'] <= int(s['sh_addr']) + int(s['sh_size']))
            offset = row['address'] - int(output_section['sh_addr'])
            original, linked = bytearray(section.data()), bytearray(output_section.data()[offset:offset + row['bytes']])
            for relocation, _, _ in relocations[index]:
                assert relocation + 4 <= len(original)
                original[relocation:relocation+4] = linked[relocation:relocation+4] = bytes(4)
            assert original == linked, row['name']
        retained = sum(row['bytes'] for row in inputs)
        assert retained == prior['flash_section_bytes']
        assert high-low >= retained
        runs[name] = {'flash_span_bytes': high-low, 'retained_input_bytes': retained,
                      'link_padding_bytes': high-low-retained, 'input_flash_sections': len(inputs),
                      'bss_bytes': int(bss['sh_size']), 'symbol_count': len(symbols),
                      'all_input_bytes_unchanged_except_link_relocations': True,
                      'getter_cases_passed': getters(output.read_bytes()), 'options': options,
                      'link_log': result.stdout+result.stderr}
    baseline = runs['baseline']['flash_span_bytes']
    for result in runs.values():
        result['saving_vs_baseline_bytes'] = baseline-result['flash_span_bytes']
        result['saving_after_4_byte_rounding'] = ((baseline+3)&~3)-((result['flash_span_bytes']+3)&~3)
    report = {'snapshot_sha256': prior['object_sha256'], 'snapshot_flash_input_bytes': prior['flash_section_bytes'],
              'roots_preserved': ROOTS, 'unresolved_layout_only_unique_placeholders': undefined,
              'exact_duplicate_allocated_section_groups_with_identical_relocations': duplicates,
              'runs': runs, 'runtime_files_changed': False, 'firmware_image_created': False,
              'limits': ['Diagnostic linked ELFs only; five unresolved functions use distinct placeholders, not real bindings',
                         'Getter smoke checks and complete symbol/root/size/alignment invariants, not all runtime behavior',
                         'Final image placement/remaining ports/physical behavior require their own gates'], 'flash_ready': False}
    (HERE / 'fit-checks.json').write_text(json.dumps(report, indent=2)+'\n')
    print(json.dumps({'snapshot_sha256': prior['object_sha256'], 'runs': runs}, indent=2))


if __name__ == '__main__':
    main()
