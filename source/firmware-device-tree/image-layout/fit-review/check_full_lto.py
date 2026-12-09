#!/usr/bin/env python3
"""Frozen current-source -Oz/full-LTO experiment; never selects production code."""
from pathlib import Path
import hashlib
import io
import json
import shlex
import shutil
import subprocess

from elftools.elf.elffile import ELFFile

from check_link_fit import ROOT, ROOTS, LINKER, getters

HERE = Path(__file__).resolve().parent
RUNTIME = ROOT / 'analysis/r11c-1304-stock/runtime-port'
MODS = ROOT / 'firmware/mods'
SEC = RUNTIME.parent / 'no-display-security'
SDK = Path('/tmp/orbit-r11c-sdk-reference/vendor/realtek/BEE3_SDK_V1.4.1/sdk/inc/bluetooth/profile')
OUT = HERE / 'full-lto'


def run(args):
    result = subprocess.run(list(map(str, args)), text=True, capture_output=True, timeout=60)
    if result.returncode:
        raise RuntimeError(result.stdout + result.stderr)
    return result.stdout + result.stderr


def inspect(path):
    program = ELFFile(io.BytesIO(path.read_bytes()))
    sections = [s for s in program.iter_sections() if int(s['sh_flags']) & 2 and int(s['sh_size'])]
    symbols = list(program.get_section_by_name('.symtab').iter_symbols())
    functions = {s.name: int(s['st_size']) for s in symbols if s.name and s['st_info']['type'] == 'STT_FUNC' and s['st_shndx'] != 'SHN_UNDEF'}
    roots = {s.name: {'address': hex(int(s['st_value'])), 'bytes': int(s['st_size'])}
             for s in symbols if s.name in ROOTS and s['st_shndx'] != 'SHN_UNDEF'}
    assert all(int(root['address'], 16) & 1 for root in roots.values())
    undefined = sorted(s.name for s in symbols if s.name and s['st_shndx'] == 'SHN_UNDEF')
    flash = [s for s in sections if s['sh_type'] != 'SHT_NOBITS']
    span = (max(int(s['sh_addr']) + int(s['sh_size']) for s in flash) - min(int(s['sh_addr']) for s in flash)
            if program['e_type'] == 'ET_EXEC' else None)
    return {'sha256': hashlib.sha256(path.read_bytes()).hexdigest(), 'type': program['e_type'],
            'flash_section_bytes': sum(int(s['sh_size']) for s in flash), 'flash_span_bytes': span,
            'bss_bytes': sum(int(s['sh_size']) for s in sections if s['sh_type'] == 'SHT_NOBITS'),
            'defined_functions': functions, 'undefined': undefined,
            'root_symbols': roots,
            'all_production_roots_retained': set(ROOTS) <= set(functions)}


def main():
    OUT.mkdir(exist_ok=True)
    compiler = shutil.which('clang'); assert compiler and LINKER.is_file()
    receipt = json.loads((RUNTIME / 'release-status.json').read_text())
    production = receipt['production_preparation']
    original = (ROOT / production['object_path']).read_bytes()
    assert hashlib.sha256(original).hexdigest() == production['object_sha256']
    expected_undefined = inspect(ROOT / production['object_path'])['undefined']
    assert len(expected_undefined) == 5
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
                                ('stock17_link.c', 'LINK'), ('stock17_gatt.c', 'GATT'),
                                ('stock17_gatt_register.c', 'GATT'), ('stock17_boot.c', 'BOOT'),
                                ('stock17_timer.c', 'TIMER'), ('stock17_clock.c', 'CLOCK'), ('stock17_app_io.c', 'APP_IO')]:
        specs.append((RUNTIME / filename, [f'-DPWNRING_SELECT_STOCK17_{selection}_ABI']))
    assert len(specs) == 27
    base = ['--target=arm-none-eabi', '-mcpu=cortex-m0plus', '-mthumb', '-mfloat-abi=soft', '-mfpu=none',
            '-std=c11', '-Oz', '-ffreestanding', '-fno-builtin', '-fno-stack-protector', '-fno-jump-tables',
            '-fno-unwind-tables', '-fno-asynchronous-unwind-tables', '-ffunction-sections', '-fdata-sections',
            '-Wall', '-Wextra', '-Werror']
    frozen = OUT / 'source'; frozen.mkdir(exist_ok=True)
    manifest = {}

    def copied(path):
        path = Path(path).resolve()
        if path.is_relative_to(ROOT):
            return frozen / 'repo' / path.relative_to(ROOT)
        if path.is_relative_to(SDK):
            return frozen / 'sdk-profile' / path.relative_to(SDK)
        return path

    # Discover and freeze exactly the user headers selected by the same ABI flags.
    for source, extra in specs:
        dep = run([compiler, *base, '-I', MODS, '-I', SDK, *extra, '-MM', source])
        dependencies = shlex.split(dep.replace('\\\n', '').split(':', 1)[1])
        for filename in dependencies:
            path = Path(filename).resolve(); destination = copied(path)
            if destination == path:
                continue
            data = path.read_bytes(); digest = hashlib.sha256(data).hexdigest()
            if path.is_relative_to(ROOT):
                rel = str(path.relative_to(ROOT))
                if rel in receipt['sources_sha256']:
                    assert digest == receipt['sources_sha256'][rel], f'Source newer than tested receipt: {rel}'
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes(data)
            manifest[str(path)] = {'sha256': digest, 'copy': str(destination.relative_to(HERE))}
    frozen_specs = [(copied(source), [str(copied(item)) if item.startswith('/') else item for item in extra]) for source, extra in specs]
    includes = ['-I', str(copied(MODS)), '-I', str(copied(SDK))]
    script = (RUNTIME / 'component.ld').read_bytes()
    (OUT / 'component.ld').write_bytes(script)
    final_script = (HERE / 'review.ld').read_bytes(); (OUT / 'final.ld').write_bytes(final_script)
    definitions = [f'--defsym={name}={0x90001 + index * 0x1000:#x}' for index, name in enumerate(expected_undefined)]
    root_flags = [f'--undefined={root}' for root in ROOTS]
    results, commands = {}, {}
    for mode, lto in [('no-lto', []), ('full-lto', ['-flto=full'])]:
        directory = OUT / mode; directory.mkdir(exist_ok=True)
        objects, command_list = [], []
        for index, (source, extra) in enumerate(frozen_specs):
            obj = directory / f'{index:02d}-{source.stem}.o'
            command = [compiler, *base, *lto, *includes, *extra, '-c', str(source), '-o', str(obj)]
            run(command); command_list.append(command); objects.append(obj)
        component = directory / 'component.o'
        command = [str(LINKER), '-r', '--gc-sections', *root_flags, '-T', str(OUT / 'component.ld'), *map(str, objects), '-o', str(component)]
        log = run(command); command_list.append(command)
        partial = inspect(component)
        assert partial['undefined'] == expected_undefined and partial['all_production_roots_retained']
        assert partial['bss_bytes'] == 600
        attributes = run(['readelf', '-A', component])
        assert 'Tag_CPU_arch: v6S-M' in attributes and 'Tag_THUMB_ISA_use: Thumb-1' in attributes
        partial['arm_attributes'] = attributes
        final = directory / 'placed.elf'
        command = [str(LINKER), '--gc-sections', '--sort-section=alignment', *root_flags, *definitions,
                   '-T', str(OUT / 'final.ld'), f'-Map={directory / "placed.map"}', str(component), '-o', str(final)]
        log += run(command); command_list.append(command)
        placed = inspect(final)
        assert placed['all_production_roots_retained'] and not placed['undefined'] and placed['bss_bytes'] == 600
        if {'runtime_brightness_on', 'runtime_brightness_off'} <= set(placed['defined_functions']):
            placed['benign_getter_cases_passed'] = getters(final.read_bytes())
        else:
            placed['benign_getter_cases_passed'] = 0
            placed['smoke_limit'] = 'Non-root getters were inlined/eliminated by LTO; full root-level regressions required before selection'
        results[mode] = {'partial': partial, 'final': placed, 'log': log}
        commands[mode] = command_list
    assert results['no-lto']['partial']['flash_section_bytes'] == production['flash_component_bytes']
    assert results['no-lto']['final']['flash_span_bytes'] == 12027
    baseline_functions = set(results['no-lto']['partial']['defined_functions'])
    lto_functions = set(results['full-lto']['partial']['defined_functions'])
    report = {'production_input_sha256': production['object_sha256'], 'source_units': len(specs), 'source_manifest': manifest,
              'compiler_version': run([compiler, '--version']).splitlines()[0], 'linker_version': run([LINKER, '--version']).strip(),
              'abi_options': base, 'roots_preserved': ROOTS, 'results': results,
              'partial_function_symbols_removed_by_lto': sorted(baseline_functions-lto_functions),
              'partial_function_symbols_added_by_lto': sorted(lto_functions-baseline_functions),
              'partial_section_saving_bytes': results['no-lto']['partial']['flash_section_bytes']-results['full-lto']['partial']['flash_section_bytes'],
              'final_span_saving_bytes': results['no-lto']['final']['flash_span_bytes']-results['full-lto']['final']['flash_span_bytes'],
              'unresolved_symbols_unchanged': expected_undefined, 'all_production_guard_defines_unchanged': True,
              'all_production_roots_preserved': True,
              'full_regressions_run': False, 'production_selection_changed': False, 'runtime_sources_changed': False, 'flash_ready': False}
    (OUT / 'commands.json').write_text(json.dumps(commands, indent=2)+'\n')
    (OUT / 'lto-checks.json').write_text(json.dumps(report, indent=2)+'\n')
    print(json.dumps({k: report[k] for k in ('source_units', 'partial_section_saving_bytes', 'final_span_saving_bytes',
                                            'partial_function_symbols_removed_by_lto', 'unresolved_symbols_unchanged', 'flash_ready')}, indent=2))


if __name__ == '__main__':
    main()
