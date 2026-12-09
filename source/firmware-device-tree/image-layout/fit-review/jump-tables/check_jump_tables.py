#!/usr/bin/env python3
"""Frozen dec9 current-source single-flag size comparison; no production edits."""
from pathlib import Path
import sys
sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import ast
import hashlib
import io
import json
import re
import shlex
import shutil

from elftools.elf.elffile import ELFFile

from check_full_lto import run, LINKER, HERE, ROOT, RUNTIME, MODS, SEC, SDK
from check_lto_variants import audit_m0

OUT = Path(__file__).resolve().parent
PIN = 'dec9b89ba59d6283541c2167377a7af7b9de93c33d7cd76a40f22185672435a2'
STAGING = ['pwnring_stage_level', 'pwnring_stage_resolve']


def inspect(path, required):
    program = ELFFile(io.BytesIO(path.read_bytes()))
    functions = {s.name: {'bytes': int(s['st_size']), 'address': hex(int(s['st_value']))}
                 for s in program.get_section_by_name('.symtab').iter_symbols()
                 if s.name and s['st_info']['type'] == 'STT_FUNC' and s['st_shndx'] != 'SHN_UNDEF'}
    assert set(required) <= set(functions)
    assert all(int(functions[name]['address'], 16) & 1 for name in required)
    sections = [s for s in program.iter_sections() if int(s['sh_flags']) & 2 and int(s['sh_size'])]
    flash = [s for s in sections if s['sh_type'] != 'SHT_NOBITS']
    missing = sorted(s.name for s in program.get_section_by_name('.symtab').iter_symbols() if s.name and s['st_shndx'] == 'SHN_UNDEF')
    return {'sha256': hashlib.sha256(path.read_bytes()).hexdigest(), 'function_symbols': functions,
            'required_symbols': {n: functions[n] for n in required}, 'undefined': missing,
            'flash_section_bytes': sum(int(s['sh_size']) for s in flash),
            'flash_span_bytes': max(int(s['sh_addr']) + int(s['sh_size']) for s in flash) - min(int(s['sh_addr']) for s in flash) if program['e_type'] == 'ET_EXEC' else None,
            'bss_bytes': sum(int(s['sh_size']) for s in sections if s['sh_type'] == 'SHT_NOBITS')}


def main():
    OUT.mkdir(exist_ok=True)
    compiler = shutil.which('clang'); assert compiler
    prepare = (RUNTIME / 'prepare.py').read_text()
    assignments = {target.id: node.value for node in ast.walk(ast.parse(prepare)) if isinstance(node, ast.Assign)
                   for target in node.targets if isinstance(target, ast.Name) and target.id in ('roots', 'production_roots', 'flags')}
    roots = [n for n in ast.literal_eval(assignments['roots']) if n != 'qring_runtime_queue_boot_init']
    roots += ast.literal_eval(assignments['production_roots'].right)
    assert len(roots) == 17
    required = roots + STAGING
    values = {'compiler': compiler, 'MODS': str(MODS), 'SDK': str(SDK)}
    flags = [ast.literal_eval(node) if isinstance(node, ast.Constant) else values[node.id] for node in assignments['flags'].elts]
    assert '-Oz' in flags and '-DPWNRING_R11C_HOT_LAYOUT' in flags
    receipt = json.loads((RUNTIME / 'release-status.json').read_text()); production = receipt['production_preparation']
    assert production['object_sha256'] == PIN
    original = (ROOT / production['object_path']).read_bytes(); assert hashlib.sha256(original).hexdigest() == PIN
    (OUT / 'selected-snapshot.o').write_bytes(original)
    missing = inspect(OUT / 'selected-snapshot.o', required)['undefined']; assert missing == ['runtime_notify', 'sec_port_apply_pairable']
    specs = [(RUNTIME / n, []) for n in ('hid_runtime.c', 'keyboard_adapter.c', 'device.c')]
    specs += [(MODS / 'hid_upload.c', [])]
    specs += [(SEC / n, []) for n in ('pairing_activation.c', 'security_policy.c', 'security_ports.c', 'keyboard_attributes.c')]
    specs += [(MODS / 'hid_libc.c', ['-DORBIT_LIBC_TEST'])]
    specs += [(RUNTIME / n, []) for n in ('event_queue.c', 'runtime_bridge.c')]
    specs += [(RUNTIME / 'stock17_division.c', ['-DPWNRING_SELECT_STOCK17_DIVISION_ABI'])]
    specs += [(MODS / 'hid_core.c', ['-DPWNRING_SELECT_STOCK17_CRC_ABI', '-include', str(RUNTIME / 'stock17_crc.h')])]
    specs += [(RUNTIME / 'stock17_nonradio.c', ['-DPWNRING_SELECT_STOCK17_NONRADIO_ABI'])]
    specs += [(RUNTIME / n, []) for n in ('irq_m0.c', 'private_store.c')]
    specs += [(RUNTIME / 'stock17_security.c', ['-DPWNRING_SELECT_STOCK17_SECURITY_ABI'])]
    specs += [(RUNTIME.parent / 'platform-port/hal-check/buffer_stage.c', [])]
    for filename, selection in [('stock17_transport.c', 'TRANSPORT'), ('stock17_brightness.c', 'BRIGHTNESS'),
                                ('stock17_link.c', 'LINK'), ('stock17_gatt.c', 'GATT'), ('stock17_gatt_register.c', 'GATT'),
                                ('stock17_boot.c', 'BOOT'), ('stock17_timer.c', 'TIMER'), ('stock17_clock.c', 'CLOCK'),
                                ('stock17_app_io.c', 'APP_IO'), ('stock17_name.c', 'NAME'), ('stock17_services.c', 'SERVICES')]:
        specs.append((RUNTIME / filename, [f'-DPWNRING_SELECT_STOCK17_{selection}_ABI']))
    assert len(specs) == 29
    frozen = OUT / 'source'; frozen.mkdir(exist_ok=True); manifest = {}

    def copy_path(path):
        path = Path(path).resolve()
        if path.is_relative_to(ROOT): return frozen / 'repo' / path.relative_to(ROOT)
        if path.is_relative_to(SDK): return frozen / 'sdk-profile' / path.relative_to(SDK)
        return path

    for source, extra in specs:
        dependencies = run([*flags, *extra, '-MM', source])
        for filename in shlex.split(dependencies.replace('\\\n', '').split(':', 1)[1]):
            path = Path(filename).resolve(); target = copy_path(path)
            if target == path: continue
            data = path.read_bytes(); digest = hashlib.sha256(data).hexdigest()
            if path.is_relative_to(ROOT) and str(path.relative_to(ROOT)) in receipt['sources_sha256']:
                assert digest == receipt['sources_sha256'][str(path.relative_to(ROOT))], path
            target.parent.mkdir(parents=True, exist_ok=True); target.write_bytes(data)
            manifest[str(path)] = {'sha256': digest, 'copy': str(target.relative_to(HERE))}
    flags = [str(copy_path(item)) if item.startswith('/') and Path(item).is_dir() else item for item in flags]
    frozen_specs = [(copy_path(source), [str(copy_path(item)) if item.startswith('/') else item for item in extra]) for source, extra in specs]
    (OUT / 'component.ld').write_bytes((RUNTIME / 'component.ld').read_bytes())
    (OUT / 'final.ld').write_bytes((HERE / 'review.ld').read_bytes())
    (OUT / 'prepare-snapshot.py').write_text(prepare)
    (OUT / 'receipt-snapshot.json').write_text(json.dumps(receipt, indent=2)+'\n')
    commands, results = {}, {}
    defs = [f'--defsym={name}={0x90001 + index * 0x1000:#x}' for index, name in enumerate(missing)]
    for mode in ['baseline', 'allow-jump-tables']:
        directory = OUT / mode; directory.mkdir(exist_ok=True)
        mode_flags = flags if mode == 'baseline' else [x for x in flags if x != '-fno-jump-tables']
        assert mode == 'baseline' or len(flags) - len(mode_flags) == 1
        objects = []; commands[mode] = []
        for index, (source, extra) in enumerate(frozen_specs):
            obj = directory / f'{index:02d}-{source.stem}.o'
            command = [*mode_flags, *extra, '-c', str(source), '-o', str(obj)]
            run(command); commands[mode].append(command); objects.append(obj)
        component = directory / 'component.o'
        command = [str(LINKER), '-r', '--gc-sections', *[f'--undefined={n}' for n in roots],
                   '-T', str(OUT / 'component.ld'), *map(str, objects), '-o', str(component)]
        run(command); commands[mode].append(command)
        partial = inspect(component, required); partial.update(audit_m0(component))
        assert partial['bss_bytes'] == 600
        if mode == 'baseline': assert partial['sha256'] == PIN
        new_missing = sorted(set(partial['undefined']) - set(missing))
        assert set(missing) <= set(partial['undefined'])
        placed = None
        if not new_missing:
            final = directory / 'placed.elf'
            command = [str(LINKER), '--gc-sections', '--sort-section=alignment', *[f'--undefined={n}' for n in required], *defs,
                       '-T', str(OUT / 'final.ld'), f'-Map={directory / "placed.map"}', str(component), '-o', str(final)]
            run(command); commands[mode].append(command)
            placed = inspect(final, required)
            assert not placed['undefined'] and placed['bss_bytes'] == 600
        results[mode] = {'partial': partial, 'final': placed, 'new_undefined': new_missing}
    report = {'selected_sha256': PIN, 'source_units': len(specs), 'production_roots': roots, 'required_staging_exports': STAGING,
              'source_manifest': manifest, 'compile_flags': flags, 'results': results, 'existing_undefined_ports': missing,
              'only_flag_change': 'remove -fno-jump-tables', 'full_behavior_regressions_run': False,
              'production_selection_changed': False, 'flash_ready': False}
    (OUT / 'commands.json').write_text(json.dumps(commands, indent=2)+'\n')
    (OUT / 'jump-table-checks.json').write_text(json.dumps(report, indent=2)+'\n')
    print(json.dumps({name: {'raw': value['partial']['flash_section_bytes'],
                             'placed': value['final']['flash_span_bytes'] if value['final'] else None,
                             'roots': len(roots), 'staging_exports': STAGING,
                             'undefined': value['partial']['undefined']} for name, value in results.items()}, indent=2))


if __name__ == '__main__': main()
