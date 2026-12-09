#!/usr/bin/env python3
"""Exercise the real bounded linker with temporary fixtures, never an OTA image."""
from pathlib import Path
import hashlib, json, shutil, subprocess, tempfile
import link_current

HERE = Path(__file__).resolve().parent
ASSEMBLY = '''.syntax unified
.cpu cortex-m0plus
.thumb
.section .text,"ax",%progbits
.global pwn_stock17_ram_initialize
.type pwn_stock17_ram_initialize,%function
.thumb_func
pwn_stock17_ram_initialize:
 nop
 bx lr
.size pwn_stock17_ram_initialize,.-pwn_stock17_ram_initialize
.section .rodata,"a",%progbits
.word 0x12345678
.section .bss.pwn_event_queue,"aw",%nobits
.balign 4
.global runtime_event_queue_storage
.type runtime_event_queue_storage,%object
runtime_event_queue_storage:
.space 600
.size runtime_event_queue_storage,.-runtime_event_queue_storage
'''

def main():
    # The preferred source can now be fully bound. Keep this negative fixture
    # on the byte-pinned historical object, not on whatever prepare selects.
    production = HERE/'trajectory-baseline-dec9.o'
    assert hashlib.sha256(production.read_bytes()).hexdigest()=='dec9b89ba59d6283541c2167377a7af7b9de93c33d7cd76a40f22185672435a2'
    rejected = []
    with tempfile.TemporaryDirectory(prefix='r11c-link-check-', dir='/tmp') as directory:
        work = Path(directory)
        def compile_source(name, source):
            assembly = work/(name+'.s'); obj = work/(name+'.o')
            assembly.write_text(source)
            subprocess.run([shutil.which('clang'), '--target=arm-none-eabi', '-mcpu=cortex-m0plus', '-mthumb', '-c', str(assembly), '-o', str(obj)], check=True, capture_output=True, timeout=30)
            return obj
        valid = compile_source('valid', ASSEMBLY)
        output = work/'checked.elf'
        result = link_current.link(valid, output)
        assert result['validation']['input_layout_valid'] and not result['flash_ready']
        good = output.read_bytes()
        cases = [
            ('unresolved', ASSEMBLY+'\n.section .rodata,"a",%progbits\n.word missing_real_port\n', 'undefined symbol: missing_real_port'),
            ('flash_overflow', ASSEMBLY+'\n.section .rodata,"a",%progbits\n.space 12000\n', 'overflow'),
            ('extra_ram', ASSEMBLY+'\n.section .bss.extra,"aw",%nobits\n.space 4\n', 'Unreviewed writable storage'),
            ('wrong_queue_size', ASSEMBLY.replace('.space 600', '.space 596'), 'Wrong queue allocation'),
        ]
        for name, source, expected in cases:
            obj = compile_source(name, source)
            try: link_current.link(obj, output)
            except ValueError as error: assert expected in str(error), str(error)
            else: raise AssertionError('Accepted '+name)
            assert output.read_bytes() == good
            rejected.append(name)
        try: link_current.link(valid, valid)
        except ValueError: rejected.append('input_output_alias')
        else: raise AssertionError('Overwrote input')
        stock_before = link_current.metadata.STOCK.read_bytes()
        for name, destination in [
            ('stock_output', link_current.metadata.STOCK),
            ('original_directory_output', link_current.metadata.STOCK.parent/'must-not-create.elf'),
            ('non_elf_output', work/'candidate.bin'),
        ]:
            existed = destination.exists()
            try: link_current.link(valid, destination)
            except ValueError as error: assert 'outside preserved original firmware' in str(error)
            else: raise AssertionError('Accepted '+name)
            assert destination.exists() == existed
            rejected.append(name)
        assert link_current.metadata.STOCK.read_bytes() == stock_before
        try: link_current.link(production, output)
        except ValueError as error:
            production_error = str(error)
            assert 'undefined symbol:' in production_error
        else: raise AssertionError('Incomplete production linked')
        assert output.read_bytes() == good
        rejected.append('incomplete_production')
    report = {'valid_temporary_fixture': True, 'rejected_cases': rejected,
              'tested_negative_input_kind':'historical incomplete dec9 baseline; not current preferred source',
              'existing_output_preserved_on_failure': True,
              'production_sha256': hashlib.sha256(production.read_bytes()).hexdigest(),
              'production_link_error': production_error,
              'temporary_fixtures_removed': True, 'firmware_package_created': False, 'flash_ready': False}
    (HERE/'link-checks.json').write_text(json.dumps(report, indent=2)+'\n')
    print(json.dumps({k:v for k,v in report.items() if k != 'production_link_error'}, indent=2))

if __name__ == '__main__': main()
