#!/usr/bin/env python3
"""At most four LLVM codegen variants of the same frozen27-unit full-LTO input."""
from pathlib import Path
import hashlib
import io
import json
import re

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_MCLASS
from elftools.elf.elffile import ELFFile

from check_full_lto import HERE, LINKER, ROOTS, inspect, run

INPUT = HERE / 'full-lto'
OUT = HERE / 'lto-variants'


def audit_m0(path):
    attrs = run(['readelf', '-A', path])
    assert 'Tag_CPU_arch: v6S-M' in attrs and 'Tag_THUMB_ISA_use: Thumb-1' in attrs
    program = ELFFile(io.BytesIO(path.read_bytes()))
    symbols = list(program.get_section_by_name('.symtab').iter_symbols())
    decoder = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
    count = 0
    for index, section in enumerate(program.iter_sections()):
        bits, size = int(section['sh_flags']), int(section['sh_size'])
        if bits & 3 == 3 and size:
            assert section.name == '.bss.pwn_event_queue' and section['sh_type'] == 'SHT_NOBITS'
            assert size == 600 and int(section['sh_addralign']) == 4
        if not bits & 4 or not size:
            continue
        mappings = sorted({(int(s['st_value']) & ~1, s.name.split('.')[0]) for s in symbols
                           if s['st_shndx'] == index and re.match(r'^\$[td](?:\.|$)', s.name)})
        assert mappings and mappings[0] == (0, '$t')
        for position, (start, kind) in enumerate(mappings):
            end = mappings[position+1][0] if position+1 < len(mappings) else size
            assert 0 <= start < end <= size
            if kind != '$t':
                continue
            instructions = list(decoder.disasm(section.data()[start:end], start))
            assert sum(instruction.size for instruction in instructions) == end-start
            for instruction in instructions:
                assert not instruction.mnemonic.startswith('it') and instruction.mnemonic not in ('cbz', 'cbnz')
                assert instruction.size == 2 or instruction.mnemonic == 'bl' or (
                    instruction.mnemonic == 'mrs' and re.fullmatch(r'r(?:[0-9]|1[0-2]), (?:primask|ipsr)', instruction.op_str)) or (
                    instruction.mnemonic == 'msr' and re.fullmatch(r'primask, r(?:[0-9]|1[0-2])', instruction.op_str))
            count += len(instructions)
    return {'instructions_audited': count, 'arm_attributes': attrs}


def main():
    OUT.mkdir(exist_ok=True)
    baseline = json.loads((INPUT / 'lto-checks.json').read_text())
    base_result = baseline['results']['full-lto']
    assert hashlib.sha256((INPUT / 'full-lto/component.o').read_bytes()).hexdigest() == base_result['partial']['sha256']
    for record in baseline['source_manifest'].values():
        assert hashlib.sha256((HERE / record['copy']).read_bytes()).hexdigest() == record['sha256']
    objects = sorted(path for path in (INPUT / 'full-lto').glob('*.o') if re.match(r'\d\d-', path.name))
    assert len(objects) == 27 and all(path.read_bytes().startswith(b'BC\xc0\xde') for path in objects)
    object_hashes = {str(path.relative_to(HERE)): hashlib.sha256(path.read_bytes()).hexdigest() for path in objects}
    missing = baseline['unresolved_symbols_unchanged']
    definitions = [f'--defsym={name}={0x90001 + index * 0x1000:#x}' for index, name in enumerate(missing)]
    roots = [f'--undefined={root}' for root in ROOTS]
    variants = [
        ('outliner-always', ['--mllvm=-enable-machine-outliner=always']),
        ('inline-threshold-0', ['--mllvm=-inline-threshold=0']),
        ('lto-O1', ['--lto-O1']),
        ('lto-O3', ['--lto-O3']),
    ]
    assert len(variants) <= 4
    results, commands = {}, {}
    for name, flags in variants:
        directory = OUT / name; directory.mkdir(exist_ok=True)
        component, final = directory / 'component.o', directory / 'placed.elf'
        partial_command = [str(LINKER), '-r', '--gc-sections', *roots, *flags,
                           '-T', str(INPUT / 'component.ld'), *map(str, objects), '-o', str(component)]
        log = run(partial_command)
        partial = inspect(component)
        assert partial['all_production_roots_retained'] and partial['undefined'] == missing and partial['bss_bytes'] == 600
        partial.update(audit_m0(component))
        final_command = [str(LINKER), '--gc-sections', '--sort-section=alignment', *roots, *definitions,
                         '-T', str(INPUT / 'final.ld'), f'-Map={directory / "placed.map"}', str(component), '-o', str(final)]
        log += run(final_command)
        placed = inspect(final)
        assert placed['all_production_roots_retained'] and not placed['undefined'] and placed['bss_bytes'] == 600
        program = ELFFile(io.BytesIO(final.read_bytes()))
        assert int(program.get_section_by_name('.bss')['sh_addr']) == 0x20e87c
        result = {'flags': flags, 'partial': partial, 'final': placed,
                  'extra_saving_vs_full_lto_bytes': base_result['final']['flash_span_bytes']-placed['flash_span_bytes'],
                  'total_saving_vs_no_lto_span_bytes': baseline['results']['no-lto']['final']['flash_span_bytes']-placed['flash_span_bytes'],
                  'outliner_functions': [n for n in partial['defined_functions'] if n.startswith('OUTLINED_FUNCTION')],
                  'partial_symbols_removed_vs_full_lto': sorted(set(base_result['partial']['defined_functions'])-set(partial['defined_functions'])),
                  'partial_symbols_added_vs_full_lto': sorted(set(partial['defined_functions'])-set(base_result['partial']['defined_functions'])),
                  'current_guard_export_assertion_passes': {'pwnring_stage_level', 'pwnring_stage_resolve'} <= set(partial['defined_functions']),
                  'missing_current_guard_exports': sorted({'pwnring_stage_level', 'pwnring_stage_resolve'}-set(partial['defined_functions'])),
                  'log': log}
        results[name] = result
        commands[name] = [partial_command, final_command]
        (directory / 'link.log').write_text(log)
    best = min(results, key=lambda name: results[name]['final']['flash_span_bytes'])
    report = {'input_bitcode_sha256': object_hashes, 'source_units': len(objects),
              'baseline_full_lto_span_bytes': base_result['final']['flash_span_bytes'], 'baseline_source_guard_defines_unchanged': True,
              'compiler_abi_options_unchanged': baseline['abi_options'], 'roots_preserved': ROOTS,
              'undefined_ports_unchanged': missing, 'variants': results, 'best_variant': best,
              'best_extra_saving_bytes': results[best]['extra_saving_vs_full_lto_bytes'],
              'best_final_span_bytes': results[best]['final']['flash_span_bytes'],
              'full_behavior_regressions_run': False, 'production_selection_changed': False,
              'source_files_edited': False, 'firmware_image_created': False, 'flash_ready': False}
    (OUT / 'commands.json').write_text(json.dumps(commands, indent=2)+'\n')
    (OUT / 'variant-checks.json').write_text(json.dumps(report, indent=2)+'\n')
    print(json.dumps({'baseline': report['baseline_full_lto_span_bytes'], 'variants': {
        name: {'span': value['final']['flash_span_bytes'], 'extra_saving': value['extra_saving_vs_full_lto_bytes'],
               'outliner_functions': len(value['outliner_functions'])} for name, value in results.items()},
        'best': best, 'best_extra_saving': report['best_extra_saving_bytes'], 'flash_ready': False}, indent=2))


if __name__ == '__main__':
    main()
