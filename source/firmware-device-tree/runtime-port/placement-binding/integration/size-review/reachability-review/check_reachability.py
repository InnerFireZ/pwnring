#!/usr/bin/env python3
"""Read-only ordinary relocation reachability; no linker or object mutation."""
import collections
import hashlib
import json
from pathlib import Path

from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection

HERE = Path(__file__).resolve().parent
OBJECT = HERE.parent/'remove_redundant_getter/build/placement-staged-candidate.o'
PIN = '168ef091815255d3b28852a0164c2871ef51b621633127465a63c35ce2772f0d'
ROOTS = (
    'qring_hid_register', 'pwn_uart_write', 'pwn_ota_write',
    'qring_command_produce', 'qring_gap_produce', 'qring_button_produce',
    'qring_signal_produce', 'qring_keyboard_produce',
    'qring_runtime_lifecycle_produce', 'qring_runtime_dispatch_queued',
    'pwn_private_initialize', 'pwn_stock17_ram_initialize', 'pwn_stock17_app_io',
    'pwn_stock17_name_get', 'pwn_stock17_adv_set', 'pwn_stock17_name_set',
    'pwn_stock17_services_initialize', 'pwn_stock17_button_gpio',
    'pwn_stock17_button_timer', 'pwn_stock17_button_release',
    'pwn_stock17_button_short', 'pwn_stock17_button_hold', 'runtime_notify',
    'pwn_uart_notify_observe', 'pwn_stock17_menu_next',
    'pwn_stock17_menu_restore', 'pwn_stock17_heart_request_gate',
)
STAGING = ('pwnring_stage_level', 'pwnring_stage_resolve')


def main():
    assert hashlib.sha256(OBJECT.read_bytes()).hexdigest() == PIN
    with OBJECT.open('rb') as handle:
        elf = ELFFile(handle)
        assert elf['e_type'] == 'ET_REL'
        sections = list(elf.iter_sections())
        symbols = list(elf.get_section_by_name('.symtab').iter_symbols())
        named = {s.name: s for s in symbols}
        graph = collections.defaultdict(set)
        edges = []
        types = collections.Counter()
        for section in sections:
            if not isinstance(section, RelocationSection):
                continue
            symtab = elf.get_section(section['sh_link'])
            for relocation in section.iter_relocations():
                symbol = symtab.get_symbol(relocation['r_info_sym'])
                target = symbol['st_shndx']
                types[relocation['r_info_type']] += 1
                if isinstance(target, int):
                    graph[section['sh_info']].add(target)
                    edges.append(dict(source=sections[section['sh_info']].name,
                                      target=sections[target].name,
                                      symbol=symbol.name,
                                      offset=relocation['r_offset'],
                                      type=relocation['r_info_type']))
        assert dict(types) == {10: 431, 2: 28}  # R_ARM_THM_CALL, R_ARM_ABS32
        parents = {}
        origins = {}
        pending = collections.deque()
        for name in ROOTS+STAGING:
            index = named[name]['st_shndx']
            assert isinstance(index, int) and sections[index]['sh_flags'] & 4
            if index not in parents:
                parents[index] = None
                origins[index] = name
                pending.append(index)
        while pending:
            source = pending.popleft()
            for target in sorted(graph[source]):
                if target not in parents:
                    parents[target] = source
                    origins[target] = origins[source]
                    pending.append(target)

        def path(index):
            result = []
            while index is not None:
                result.append(sections[index].name)
                index = parents[index]
            return list(reversed(result))

        functions = []
        for symbol in symbols:
            if symbol['st_info']['type'] != 'STT_FUNC' or not symbol['st_size']:
                continue
            index = symbol['st_shndx']
            assert isinstance(index, int)
            reached = index in parents
            functions.append(dict(name=symbol.name, size=symbol['st_size'],
                                  section=sections[index].name,
                                  reached=reached,
                                  root=origins.get(index),
                                  path=path(index) if reached else []))
        functions.sort(key=lambda f: (-f['size'], f['name']))
        data = [dict(name=s.name, size=s['sh_size'], reached=i in parents)
                for i, s in enumerate(sections)
                if s['sh_flags'] & 2 and not s['sh_flags'] & 4]
        undefined = sorted(s.name for s in symbols
                           if s.name and s['st_shndx'] == 'SHN_UNDEF')
        assert len(functions) == 179 and all(f['reached'] for f in functions)
        assert len(data) == 12 and all(d['reached'] for d in data)
        assert undefined == ['runtime_placement_model', 'runtime_placement_submit']
        report = dict(object=str(OBJECT), object_sha256=PIN,
                      roots=list(ROOTS), staging_exports=list(STAGING),
                      method='section relocation closure from required entries only; no extra data roots needed',
                      relocation_types=dict(types), functions=functions,
                      allocated_data_sections=data, edges=edges,
                      unreachable_function_symbols=[], reclaimable_bytes=0,
                      largest_dead_source_functions_inspected=0,
                      undefined_ports=undefined, linker_invoked=False,
                      object_or_source_changed=False, flash_ready=False,
                      checker_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest())
    assert hashlib.sha256(OBJECT.read_bytes()).hexdigest() == PIN
    (HERE/'reachability.json').write_text(json.dumps(report, indent=2)+'\n')
    print('PASS: all179 functions and12 data sections entry-reachable; zero dead-function bytes')
    for function in functions[:3]:
        print(function['name'], function['size'], '<-'.join(reversed(function['path'])))


if __name__ == '__main__':
    main()
