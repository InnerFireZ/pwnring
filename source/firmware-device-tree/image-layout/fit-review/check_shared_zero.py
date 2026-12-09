#!/usr/bin/env python3
"""One isolated shared byte-clear experiment; no production source edits."""
from pathlib import Path
import difflib
import hashlib
import json
import shutil

from check_current_lto import HERE, LINKER, run, inspect, audit_m0

BASE = HERE / 'current-e72c'
OUT = BASE / 'shared-zero'


def main():
    OUT.mkdir(exist_ok=True); source_dir = OUT / 'sources'; source_dir.mkdir(exist_ok=True)
    baseline = json.loads((BASE / 'current-lto-checks.json').read_text())
    commands = json.loads((BASE / 'commands.json').read_text())
    roots = baseline['production_roots']; required = roots + baseline['required_staging_exports']
    frozen = BASE / 'source/repo'
    runtime = frozen / 'analysis/r11c-1304-stock/runtime-port'
    files = {
        'hid_runtime.c': (runtime / 'hid_runtime.c', 'uint8_t *p=(uint8_t *)s;for(unsigned i=0;i<sizeof(*s);i++)p[i]=0;', '__aeabi_memclr(s,sizeof(*s));'),
        'keyboard_adapter.c': (runtime / 'keyboard_adapter.c', 'uint8_t *raw=(uint8_t *)s;for(unsigned i=0;i<sizeof(*s);i++)raw[i]=0;', '__aeabi_memclr(s,sizeof(*s));'),
        'stock17_name.c': (runtime / 'stock17_name.c', 'for(unsigned i=0;i<31;i++)NAME->adv[i]=0;', '__aeabi_memclr(NAME->adv,31);'),
        'hid_libc.c': (frozen / 'firmware/mods/hid_libc.c', None, None),
    }
    diffs = []; hashes = {}
    for name, (path, old, new) in files.items():
        original = path.read_text()
        if old is not None:
            assert original.count(old) == 1, name
            modified = 'extern void __aeabi_memclr(void *,__SIZE_TYPE__);\n' + original.replace(old, new)
        else:
            modified = original + '\nvoid __aeabi_memclr(void *,size_t) __attribute__((alias("__aeabi_memclr4")));\n'
        (source_dir / name).write_text(modified)
        diffs += list(difflib.unified_diff(original.splitlines(True), modified.splitlines(True), fromfile=str(path), tofile=str(source_dir / name)))
        hashes[name] = {'before': hashlib.sha256(original.encode()).hexdigest(), 'after': hashlib.sha256(modified.encode()).hexdigest()}
    (OUT / 'experiment.diff').write_text(''.join(diffs))
    test = '''#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <assert.h>
#include <stdio.h>
extern void __aeabi_memclr(void *,size_t);
int main(void){
 uint8_t actual[2120],expected[2120];unsigned cases=0;
 for(unsigned offset=0;offset<4;offset++)for(unsigned n=0;n<=2108;n++){
  memset(actual,0xa5,sizeof(actual));memcpy(expected,actual,sizeof(actual));
  for(unsigned i=0;i<n;i++)expected[offset+i]=0;
  __aeabi_memclr(actual+offset,n);assert(!memcmp(actual,expected,sizeof(actual)));cases++;
 }
 printf("Shared generic byte clear: %u bounds/alignment cases PASS\\n",cases);
}
'''
    (OUT / 'zero_test.c').write_text(test)
    compiler = shutil.which('clang'); assert compiler
    host_command = [compiler, '-O1', '-g', '-fsanitize=address,undefined', '-DORBIT_LIBC_TEST',
                    str(source_dir / 'hid_libc.c'), str(OUT / 'zero_test.c'), '-o', str(OUT / 'zero-test')]
    host_log = run(host_command) + run([OUT / 'zero-test'])
    definitions = [f'--defsym={name}={0x90001+index*0x1000:#x}' for index, name in enumerate(baseline['undefined_ports_unchanged'])]
    results, recorded_commands = {}, {'host': host_command}
    for mode in ('no-lto', 'full-lto'):
        directory = OUT / mode; directory.mkdir(exist_ok=True)
        compiled = []; recorded_commands[mode] = []
        for original_command in commands[mode]:
            if '-c' not in original_command: continue
            source = Path(original_command[original_command.index('-c')+1]); obj = Path(original_command[original_command.index('-o')+1])
            if source.name in files:
                command = list(original_command); command[command.index('-c')+1] = str(source_dir / source.name)
                obj = directory / obj.name; command[command.index('-o')+1] = str(obj)
                command[1:1] = ['-I', str(runtime)]
                run(command); recorded_commands[mode].append(command)
            compiled.append(obj)
        assert len(compiled) == 28
        component, final = directory / 'component.o', directory / 'placed.elf'
        keep = roots if mode == 'no-lto' else required
        command = [str(LINKER), '-r', '--gc-sections', *[f'--undefined={n}' for n in keep],
                   '-T', str(BASE / 'component.ld'), *map(str, compiled), '-o', str(component)]
        run(command); recorded_commands[mode].append(command)
        partial = inspect(component, required); partial.update(audit_m0(component))
        assert partial['undefined'] == baseline['undefined_ports_unchanged'] and partial['bss_bytes'] == 600
        command = [str(LINKER), '--gc-sections', '--sort-section=alignment', *[f'--undefined={n}' for n in required], *definitions,
                   '-T', str(BASE / 'final.ld'), f'-Map={directory / "placed.map"}', str(component), '-o', str(final)]
        run(command); recorded_commands[mode].append(command)
        placed = inspect(final, required); assert not placed['undefined'] and placed['bss_bytes'] == 600
        results[mode] = {'partial': partial, 'final': placed,
                         'saving_vs_same_mode_bytes': baseline['results'][mode]['final']['flash_span_bytes']-placed['flash_span_bytes']}
    report = {'selected_input_sha256': baseline['selected_sha256'], 'source_changes': hashes, 'results': results,
              'host_memory_equivalence_cases': 8436, 'host_sanitizers': host_log, 'all_roots_and_staging_exports_preserved': True,
              'profile_capacity_or_guards_changed': False, 'production_sources_edited': False, 'production_selection_changed': False,
              'full_runtime_regressions_run': False, 'flash_ready': False}
    (OUT / 'commands.json').write_text(json.dumps(recorded_commands, indent=2)+'\n')
    (OUT / 'zero-checks.json').write_text(json.dumps(report, indent=2)+'\n')
    print(json.dumps({name: {'raw': value['partial']['flash_section_bytes'], 'span': value['final']['flash_span_bytes'],
                             'saving': value['saving_vs_same_mode_bytes']} for name, value in results.items()}, indent=2))


if __name__ == '__main__': main()
