#!/usr/bin/env python3
"""Compiled service-add, native capacity allocation and activation ownership."""
from datetime import datetime, timezone
from pathlib import Path
import hashlib
import io
import json
import shutil
import struct
import subprocess
import tempfile

from elftools.elf.elffile import ELFFile
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_MODE_MCLASS, UC_HOOK_CODE
from unicorn.arm_const import *

import check_gatt_send as send

HERE, BASE, t = send.HERE, send.BASE, send.t
OUT, ATTRS, TABLE, REQUEST = 0x202300, 0x204800, 0x205000, 0x206000
CALLBACKS = [0x850101, 0x850201, 0x850301]


def captured_pages():
    pages, evidence = send.captured_pages()
    receipt = json.loads((send.CAPTURES / 'sixteenth-live-read-checks.json').read_text())
    assert receipt['trace_sha256'] == 'db2aa8e289b2154c4f4bfaa7235aa10c9f561b727bf8723e311439bdd7e8eab8'
    assert receipt['all_operations_successful'] and receipt['operation_count'] == 19
    assert receipt['uart_restore_acknowledged'] and receipt['address'] == 'XX:XX:XX:XX:XX:XX'
    assert receipt['hardware'] == 'RT11C_V1.0' and receipt['firmware'] == 'RT11C_1.00.12_250610'
    for address, pin in [(0x821518, 'c868adba3d9cec5ca7ef988044d608b4bae559518111c9f7aca5b8a4f44f7180'),
                         (0x82167c, '8a73753b3df5c8dc1bc0a825491c3cf98d56e8c57081c904dc06a7b3563583a9')]:
        record = next(p for p in receipt['samples'] if int(p['address'], 16) == address)
        p = send.CAPTURES / f'sixteenth-{address:08x}.sample'; data = p.read_bytes()
        assert record['repeats_match'] and record['sha256'] == pin
        assert hashlib.sha256(data).hexdigest() == pin and len(data) == record['bytes']
        pages.append((address, data)); evidence.append({**record, 'file': str(p.relative_to(BASE))})
    return pages, evidence


def compile_port(directory):
    clang = shutil.which('clang')
    linker = t.ROOT / 'analysis/hid-project/tools/lld/usr/lib/llvm-21/bin/ld.lld'
    assert clang and linker.is_file()
    obj, elf_path = directory / 'register.o', directory / 'register.elf'
    subprocess.run([clang, '--target=armv6m-none-eabi', '-mcpu=cortex-m0plus', '-mthumb', '-Oz',
                    '-ffreestanding', '-fno-builtin', '-fno-unwind-tables', '-fno-asynchronous-unwind-tables',
                    '-DPWNRING_SELECT_STOCK17_GATT_ABI', '-I', str(BASE / 'runtime-port'),
                    '-c', str(HERE / 'stock17_gatt_register.c'), '-o', str(obj)], check=True)
    subprocess.run([str(linker), '-Ttext=0x850000', '--entry=runtime_server_register', str(obj), '-o', str(elf_path)], check=True)
    elf = ELFFile(io.BytesIO(elf_path.read_bytes()))
    symbol = next(s for s in elf.get_section_by_name('.symtab').iter_symbols() if s.name == 'runtime_server_register')
    code = [(int(s['sh_addr']), s.data()) for s in elf.iter_sections()
            if int(s['sh_flags']) & 2 and s['sh_type'] != 'SHT_NOBITS' and int(s['sh_size'])]
    return int(symbol['st_value']), code, hashlib.sha256(obj.read_bytes()).hexdigest()


def setup(raw, pages, compiled=()):
    cpu = Uc(UC_ARCH_ARM, UC_MODE_THUMB | UC_MODE_MCLASS)
    cpu.mem_map(0, 0x40000); cpu.mem_map(0x800000, 0x90000); cpu.mem_map(0x200000, 0x20000)
    cpu.mem_write(0x200000, b'\xa5' * 0x20000)
    cpu.mem_write(0x826400, raw[0x450:])
    for address, data in pages + list(compiled):
        cpu.mem_write(address, data)
    cpu.reg_write(UC_ARM_REG_SP, 0x203000); cpu.reg_write(UC_ARM_REG_LR, 0x1001)
    return cpu


def readable(raw, pages, compiled, address, size):
    app = 0x826400 <= address and address + size <= 0x826400 + len(raw) - 0x450
    assert app or any(start <= address and address + size <= start + len(data) for start, data in pages + list(compiled)), hex(address)


def registrations(raw, pages, entry, compiled):
    results = []
    for name, count, capacity, busy, ready, inflight, allocated, accepted in [
        ('append_before_ready', 5, 6, 0, 0, 0, 1, 1),
        ('activation_accepted', 5, 6, 0, 1, 0, 1, 1),
        ('activation_failure_keeps_appended_record', 5, 6, 0, 1, 0, 1, 0),
        ('activation_allocation_failed', 5, 6, 0, 1, 0, 0, 1),
        ('pending_activation_skips_resubmit', 5, 6, 0, 1, 1, 1, 1),
        ('full_service_table', 6, 6, 0, 0, 0, 1, 1),
        ('busy_service_table', 5, 6, 1, 0, 0, 1, 1),
    ]:
        cpu = setup(raw, pages, compiled)
        attributes = bytes(range(28)) * 11
        old = b''.join(bytes([i + 1]) * 28 for i in range(count))
        cpu.mem_write(TABLE, old + bytes((capacity - count) * 28))
        table_before = bytes(cpu.mem_read(TABLE, capacity * 28))
        control = bytes([count, count, capacity, busy, 0, inflight, 0, 0]) + struct.pack('<II', TABLE, 0x82d065)
        cpu.mem_write(0x2077a0, control)
        cpu.mem_write(0x20775c, bytes([ready]))
        cpu.mem_write(0x207484, b'\x01')
        cpu.mem_write(OUT - 4, b'LEFT\xffRIGHT')
        cpu.mem_write(ATTRS, attributes)
        cpu.mem_write(0x203000, struct.pack('<II', *CALLBACKS[1:]))
        redzone, calls, path = t.seed(cpu), [], []
        appended = count < capacity and not busy
        activation = bool(appended and ready and not inflight)
        expected_return = int(appended and (not activation or allocated and accepted))

        def hook(c, address, size, ignored):
            args = [c.reg_read(r) for r in send.REGS]
            if address == 0x12c8a:
                assert activation and args[:2] == [0, 12]
                calls.append('temporary_allocate')
                c.mem_write(REQUEST, bytes(12)); t.returned(c, REQUEST if allocated else 0)
            elif address == 0x80e560:
                assert args[:2] == [308, 28]
                t.returned(c, 11)
            elif address == 0x811a58:
                assert args[:2] == [1, REQUEST]
                request = bytes(c.mem_read(REQUEST, 12))
                assert request == struct.pack('<HHIHH', 11, 0, ATTRS, 0, 0)
                calls.append('registration_request'); t.returned(c, accepted)
            elif address == 0x12d4c:
                assert args[0] == REQUEST
                calls.append('temporary_free'); t.returned(c)
            elif address == 0x5aa8:
                t.returned(c)
            elif address in (0x83c008, 0x4926, 0x81b8a8, 0x81bdc0, 0x820b30, 0x820b54, 0x821588, 0x81bbd4, 0x81c416):
                path.append(hex(address))
            elif address == 0x1000:
                c.emu_stop()
            else:
                readable(raw, pages, compiled, address, size)

        cpu.hook_add(UC_HOOK_CODE, hook)
        for register, value in zip(send.REGS, [OUT, ATTRS, len(attributes), CALLBACKS[0]]):
            cpu.reg_write(register, value)
        cpu.emu_start(entry | 1, 0x1000, count=10000)
        assert cpu.reg_read(UC_ARM_REG_PC) == 0x1000
        assert cpu.reg_read(UC_ARM_REG_R0) == expected_return, name
        assert bytes(cpu.mem_read(OUT - 4, 10)) == b'LEFT' + bytes([count]) + b'RIGHT'
        expected = bytearray(table_before)
        if appended:
            record = bytearray(28); record[1] = count
            record[0] = int(activation and allocated and accepted)
            struct.pack_into('<H', record, 2, len(attributes))
            struct.pack_into('<I', record, 8, ATTRS)
            struct.pack_into('<III', record, 16, *CALLBACKS)
            expected[count*28:(count+1)*28] = record
        assert bytes(cpu.mem_read(TABLE, capacity * 28)) == expected, name
        assert bytes(cpu.mem_read(ATTRS, len(attributes))) == attributes
        expected_calls = []
        if activation:
            expected_calls = ['temporary_allocate']
            if allocated:
                expected_calls += ['registration_request', 'temporary_free']
        assert calls == expected_calls, name
        expected_control = bytearray(control); expected_control[0] = count + int(appended)
        if activation and allocated and accepted:
            expected_control[3] = 1
        assert bytes(cpu.mem_read(0x2077a0, 16)) == expected_control, name
        expected_path = ['0x83c008', '0x4926', '0x81b8a8', '0x81bdc0', '0x820b30', '0x820b54']
        if activation:
            expected_path += ['0x821588']
        expected_path += ['0x81bbd4', '0x81c416']
        assert path == expected_path
        t.preserved(cpu, redzone)
        results.append({'name': name, 'return': expected_return, 'out_service_even_on_failure': count,
                        'record_appended': bool(appended), 'attribute_storage_retained': bool(appended),
                        'activation_request_attempted': activation, 'native_path': path,
                        'general_stock_callback_preserved': True, 'passed': True})
    return results


def capacities(raw, pages):
    results = []
    for requested, builtin, allocated in [(5, 0, 1), (6, 0, 1), (5, 1, 1), (6, 1, 1), (6, 0, 0)]:
        cpu = setup(raw, pages)
        cpu.mem_write(0x207484, bytes([builtin]))
        cpu.mem_write(0x2077a0, bytes(16))
        redzone, calls = t.seed(cpu), []
        capacity = requested + 2 * builtin

        def hook(c, address, size, ignored):
            args = [c.reg_read(r) for r in send.REGS]
            if address == 0x810ed0:
                t.returned(c, 1)
            elif address == 0x12c8a:
                assert args[:2] == [0, 28 * capacity]
                calls.append({'allocate_table_bytes': args[1]})
                cpu.mem_write(TABLE, bytes(28 * capacity))
                t.returned(c, TABLE if allocated else 0)
            elif address == 0x816660:
                assert builtin and allocated and args[:2] == [1, 1]
                calls.append({'builtin_initialization_args': args[:2]}); t.returned(c)
            elif address == 0x5aa8:
                t.returned(c)
            elif address == 0x1000:
                c.emu_stop()
            else:
                readable(raw, pages, [], address, size)

        cpu.hook_add(UC_HOOK_CODE, hook)
        cpu.reg_write(UC_ARM_REG_R0, requested)
        cpu.emu_start(0x83bfef, 0x1000, count=10000)
        assert cpu.reg_read(UC_ARM_REG_PC) == 0x1000
        assert cpu.mem_read(0x2077a2, 1)[0] == capacity
        assert int.from_bytes(cpu.mem_read(0x2077a8, 4), 'little') == (TABLE if allocated else 0)
        assert len(calls) == 1 + int(builtin and allocated)
        t.preserved(cpu, redzone)
        results.append({'requested_custom_capacity': requested, 'builtins_enabled': builtin,
                        'actual_capacity': capacity, 'table_bytes': 28 * capacity,
                        'allocation_succeeded': bool(allocated), 'calls': calls, 'passed': True})
    return results


def general_callback(raw, pages):
    results = []
    for callback in [0, 0x850101]:
        cpu = setup(raw, pages)
        before = bytes(range(16)); cpu.mem_write(0x2077a0, before)
        redzone = t.seed(cpu)

        def hook(c, address, size, ignored):
            if address == 0x1000:
                c.emu_stop()
            else:
                readable(raw, pages, [], address, size)

        cpu.hook_add(UC_HOOK_CODE, hook)
        cpu.reg_write(UC_ARM_REG_R0, callback)
        cpu.emu_start(0x83c061, 0x1000, count=10000)
        assert cpu.reg_read(UC_ARM_REG_PC) == 0x1000
        assert bytes(cpu.mem_read(0x2077a0, 16)) == before[:12] + struct.pack('<I', callback)
        t.preserved(cpu, redzone)
        results.append({'callback': hex(callback), 'stock_owned_slot': '0x2077ac',
                        'null_or_replacement_accepted_without_ownership_check': True, 'passed': True})
    return results


def main():
    raw = t.ORIGINAL.read_bytes(); assert hashlib.sha256(raw).hexdigest() == t.PIN
    pages, evidence = captured_pages()
    with tempfile.TemporaryDirectory(prefix='pwnring-gatt-register-') as directory:
        entry, compiled, obj_hash = compile_port(Path(directory))
        results = {'registration': registrations(raw, pages, entry, compiled),
                   'capacity': capacities(raw, pages), 'general_callback': general_callback(raw, pages)}
    assert t.ORIGINAL.read_bytes() == raw
    sources = [Path(__file__), HERE / 'stock17_gatt_register.c', BASE / 'runtime-port/platform.h']
    report = {'checked_at_utc': datetime.now(timezone.utc).isoformat(), 'original_stock17_sha256': t.PIN,
              'source_sha256': {str(p.relative_to(t.ROOT)): hashlib.sha256(p.read_bytes()).hexdigest() for p in sources},
              'compiled_object_sha256': obj_hash, 'pages': evidence,
              'cases': sum(map(len, results.values())), 'results': results,
              'substitutions': ['12c8a zero allocation', '12d4c free', '80e560 divide', '811a58 registration request acceptance',
                                '810ed0 init-ready result', '816660 built-in initialization', '5aa8 log'],
              'source_binding_qualified': True, 'attribute_storage_retained': True,
              'native_extra_service_heap_bytes': 28,
              'registration_completion_or_live_capacity_change_proven': False,
              'hardware_tested': False, 'firmware_image_created': False, 'flash_ready': False}
    (HERE / 'gatt-register-checks.json').write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps({'cases': report['cases'], 'compiled_registration_source_qualified': True,
                      'extra_native_service_heap_bytes': 28, 'flash_ready': False}))


if __name__ == '__main__':
    main()
