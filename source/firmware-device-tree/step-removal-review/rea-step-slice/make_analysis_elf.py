#!/usr/bin/env python3
"""Wrap unchanged original bytes for Thumb-aware static analysis, never OTA."""
from pathlib import Path
import hashlib
import io
import json
import subprocess

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]
ORIGINAL = ROOT / 'firmware/original/R11C_1304/RT11C_1.00.17_251215.bin'
PIN = '2d0f480efde36a17bdd1896020fff2a4f2b3105da72077b1d0b9664a29aaf1c2'
BIAS = 0x825fb0
POINTS = ((0x826400, 'original_thumb_entry'),
          (0x831a84, 'original_step_increment'),
          (0x83f48c, 'original_xyz_processor'),
          (0x83f5a4, 'original_step_delta_read'))


def main():
    raw = ORIGINAL.read_bytes()
    assert hashlib.sha256(raw).hexdigest() == PIN
    assembly = ['.syntax unified', '.thumb', '.section .header,"a",%progbits',
                f'.incbin "{ORIGINAL}",80,1024', '.section .text,"ax",%progbits']
    for index, (address, name) in enumerate(POINTS):
        end = POINTS[index+1][0] if index+1 < len(POINTS) else BIAS+len(raw)
        assembly += [f'.global {name}', f'.type {name},%function', '.thumb_func',
                     f'{name}:', f'.incbin "{ORIGINAL}",{address-BIAS},{end-address}']
    asm = HERE / 'original-analysis.S'
    script = HERE / 'original-analysis.ld'
    output = HERE / 'original-analysis.elf'
    asm.write_text('\n'.join(assembly)+'\n')
    script.write_text('ENTRY(original_thumb_entry)\nSECTIONS {\n'
                      ' .header 0x826000 : { *(.header) }\n'
                      ' .text 0x826400 : { *(.text) }\n}\n')
    linker = ROOT / 'analysis/hid-project/tools/lld/usr/lib/llvm-21/bin/ld.lld'
    assert linker.is_file()
    command = ['/usr/bin/clang', '--target=arm-none-eabi', '-mcpu=cortex-m0plus',
               '-mthumb', '-mfloat-abi=soft', '-nostdlib', '-fuse-ld='+str(linker),
               '-Wl,--build-id=none', '-Wl,-T,'+str(script), str(asm), '-o', str(output)]
    result = subprocess.run(command, capture_output=True, text=True, timeout=30)
    assert result.returncode == 0, result.stdout+result.stderr
    wrapped = output.read_bytes()
    elf = ELFFile(io.BytesIO(wrapped))
    assert elf['e_machine'] == 'EM_ARM' and elf['e_entry'] == 0x826401
    for section_name, address, data in (
        ('.header', 0x826000, raw[80:1104]), ('.text', 0x826400, raw[1104:])):
        section = elf.get_section_by_name(section_name)
        assert section['sh_addr'] == address and section.data() == data
    symbols = list(elf.get_section_by_name('.symtab').iter_symbols())
    for address, name in POINTS:
        matches = [s for s in symbols if s.name == name]
        assert len(matches) == 1 and matches[0]['st_value'] == address+1
        assert matches[0]['st_info']['type'] == 'STT_FUNC'
    assert hashlib.sha256(ORIGINAL.read_bytes()).hexdigest() == PIN
    report = dict(original=str(ORIGINAL), original_sha256=PIN, command=command,
                  elf_sha256=hashlib.sha256(wrapped).hexdigest(), entry='0x826401',
                  source_bytes_unchanged=True, ram_mapped=False, rom_mapped=False,
                  kind='Original-byte analysis ELF with Thumb symbols; never a custom firmware/OTA',
                  flash_ready=False)
    (HERE / 'wrapper-checks.json').write_text(json.dumps(report, indent=2)+'\n')
    print('PASS: original application bytes and Thumb entry/symbols unchanged; analysis ELF only')


if __name__ == '__main__':
    main()
