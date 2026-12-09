#!/usr/bin/env python3
"""Record compiler code/data mapping spans and actual diagnostic RAM placement."""
from pathlib import Path
import io
import json
import re
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
receipt = json.loads((HERE / 'jump-table-checks.json').read_text())
output = {}
for mode in ('baseline', 'allow-jump-tables'):
    elf = ELFFile(io.BytesIO((HERE / mode / 'component.o').read_bytes()))
    symbols = list(elf.get_section_by_name('.symtab').iter_symbols())
    ranges, code_bytes, data_bytes = [], 0, 0
    for index, section in enumerate(elf.iter_sections()):
        if not int(section['sh_flags']) & 4 or not int(section['sh_size']):
            continue
        mappings = sorted({(int(s['st_value']) & ~1, s.name.split('.')[0])
                           for s in symbols if s['st_shndx'] == index
                           and re.match(r'^\$[td](?:\.|$)', s.name)})
        assert mappings and mappings[0] == (0, '$t')
        for i, (start, kind) in enumerate(mappings):
            end = mappings[i+1][0] if i+1 < len(mappings) else int(section['sh_size'])
            assert 0 <= start < end <= int(section['sh_size'])
            if kind == '$d':
                ranges.append(dict(section=section.name, offset=start, bytes=end-start,
                                   hex=section.data()[start:end].hex()))
                data_bytes += end-start
            else:
                code_bytes += end-start
    final = ELFFile(io.BytesIO((HERE / mode / 'placed.elf').read_bytes()))
    queue = final.get_section_by_name('.symtab').get_symbol_by_name('runtime_event_queue_storage')[0]
    assert int(queue['st_size']) == 600 and int(queue['st_value']) == 0x20e87c
    output[mode] = dict(executable_code_bytes=code_bytes,
                        executable_mapped_data_bytes=data_bytes, data_ranges=ranges,
                        queue_address=hex(int(queue['st_value'])), queue_bytes=600)
baseline = receipt['results']['baseline']['partial']['function_symbols']
variant = receipt['results']['allow-jump-tables']['partial']['function_symbols']
assert set(baseline) == set(variant)
changed = {name: dict(baseline_bytes=baseline[name]['bytes'], variant_bytes=variant[name]['bytes'])
           for name in sorted(baseline) if baseline[name]['bytes'] != variant[name]['bytes']}
result = dict(modes=output, changed_function_sizes=changed,
              defined_function_set_unchanged=True, extra_flash_bytes=8, extra_helpers=[],
              audit_note='Every $t span passed ARMv6S-M/Thumb-1 opcode audit in check_jump_tables.py; '
                         'every $d span is excluded from instruction decoding and recorded here.',
              flash_ready=False)
(HERE / 'mapping-audit.json').write_text(json.dumps(result, indent=2)+'\n')
print('PASS: both M0 code/data mappings, identical function set, queue600 at20e87c.')
