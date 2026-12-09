#!/usr/bin/env python3
"""Compiled port through stock17 wrapper/current ROM: copied send acceptance."""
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

import check_native_transport as t

HERE = Path(__file__).resolve().parent
BASE = HERE.parent
CAPTURES = BASE / 'stock-code-probe'
REGS = [UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3]
HEAP, RECORDS, SERVICES, PACKET = 0x206000, 0x204000, 0x205000, 0x202000


def captured_pages():
    prior = json.loads((HERE / 'server-capture-request.json').read_text())
    pages, evidence = [], []
    for rec in prior['existing_pages']:
        p = BASE / rec['file']
        data = p.read_bytes()
        assert hashlib.sha256(data).hexdigest() == rec['sha256'] and len(data) == rec['bytes']
        pages.append((int(rec['address'], 16), data))
        evidence.append({**rec, 'file': str(p.relative_to(BASE))})
    first = json.loads((CAPTURES / 'live-read-checks.json').read_text())
    rec = next(p for p in first['samples'] if p['address'] == '0x4900')
    data = (CAPTURES / 'code-00004900.sample').read_bytes()
    assert rec['repeat_match'] and hashlib.sha256(data).hexdigest() == rec['sha256']
    assert rec['sha256'] == '67f9ccc76d9b5637c5c4a574a34cd288a20cf1000eaa404b5d52b3b317e8edff'
    pages.append((0x4900, data)); evidence.append(rec)
    for prefix, trace_pin, addresses in [
        ('fourteenth', 'c4abad018ca5c57fb975705d0c3945ed1bcb38bab57dc99a275db013c1c469ac', [0x81be00]),
        ('fifteenth', 'b8791425363bebde31a0725ffda6f89b93d376769537c8aeb2c70c3df7eaf1c3',
         [0x4b00, 0x2016ac, 0x82157c, 0x8216a8, 0x820b30, 0x81bbd4, 0x81c416]),
    ]:
        receipt = json.loads((CAPTURES / f'{prefix}-live-read-checks.json').read_text())
        assert receipt['trace_sha256'] == trace_pin and receipt['all_operations_successful']
        assert receipt['address'] == 'XX:XX:XX:XX:XX:XX'
        assert receipt['hardware'] == 'RT11C_V1.0' and receipt['firmware'] == 'RT11C_1.00.12_250610'
        assert receipt['uart_restore_acknowledged']
        for address in addresses:
            rec = next(p for p in receipt['samples'] if int(p['address'], 16) == address)
            p = CAPTURES / f'{prefix}-{address:08x}.sample'
            data = p.read_bytes()
            assert rec['repeats_match'] and len(data) == rec['bytes']
            assert hashlib.sha256(data).hexdigest() == rec['sha256']
            for start, old in pages:
                left, right = max(address, start), min(address + len(data), start + len(old))
                if left < right:
                    assert data[left-address:right-address] == old[left-start:right-start]
            pages.append((address, data)); evidence.append({**rec, 'file': str(p.relative_to(BASE))})
    return pages, evidence


def compile_port(directory):
    clang = shutil.which('clang')
    linker = t.ROOT / 'analysis/hid-project/tools/lld/usr/lib/llvm-21/bin/ld.lld'
    assert clang and linker.is_file()
    obj, elf_path = directory / 'gatt.o', directory / 'gatt.elf'
    subprocess.run([clang, '--target=armv6m-none-eabi', '-mcpu=cortex-m0plus', '-mthumb', '-Oz',
                    '-ffreestanding', '-fno-builtin', '-fno-unwind-tables', '-fno-asynchronous-unwind-tables',
                    '-DPWNRING_SELECT_STOCK17_GATT_ABI', '-I', str(BASE / 'runtime-port'),
                    '-c', str(HERE / 'stock17_gatt.c'), '-o', str(obj)], check=True)
    subprocess.run([str(linker), '-Ttext=0x850000', '--entry=runtime_server_send', str(obj), '-o', str(elf_path)], check=True)
    elf = ELFFile(io.BytesIO(elf_path.read_bytes()))
    symbol = next(s for s in elf.get_section_by_name('.symtab').iter_symbols() if s.name == 'runtime_server_send')
    code = [(int(s['sh_addr']), s.data()) for s in elf.iter_sections()
            if int(s['sh_flags']) & 2 and s['sh_type'] != 'SHT_NOBITS' and int(s['sh_size'])]
    return int(symbol['st_value']), code, hashlib.sha256(obj.read_bytes()).hexdigest()


def sends(raw, pages, entry, compiled):
    results = []
    for name, valid, mtu, credits, service, length, pointer, allocate, accepted in [
        ('accepted_copied', 1, 23, 1, 1, 8, PACKET, 1, 1),
        ('submit_rejected_frees', 1, 23, 3, 1, 8, PACKET, 1, 0),
        ('nonzero_submit_is_accepted', 1, 23, 3, 1, 8, PACKET, 1, 2),
        ('allocation_failed', 1, 23, 3, 1, 8, PACKET, 0, 1),
        ('invalid_connection', 0, 23, 3, 1, 8, PACKET, 1, 1),
        ('mtu_overflow_rejected', 1, 23, 3, 1, 21, PACKET, 1, 1),
        ('no_credits', 1, 23, 0, 1, 8, PACKET, 1, 1),
        ('invalid_service', 1, 23, 3, 2, 8, PACKET, 1, 1),
        ('mtu_exact_limit', 1, 23, 3, 1, 20, PACKET, 1, 1),
        ('null_payload_becomes_zero_length', 1, 23, 3, 1, 8, 0, 1, 1),
        ('zero_length', 1, 23, 3, 1, 0, PACKET, 1, 1),
    ]:
        cpu = Uc(UC_ARCH_ARM, UC_MODE_THUMB | UC_MODE_MCLASS)
        cpu.mem_map(0, 0x40000); cpu.mem_map(0x800000, 0x90000); cpu.mem_map(0x200000, 0x20000)
        cpu.mem_write(0x200000, b'\xa5' * 0x20000)
        cpu.mem_write(0x826400, raw[0x450:])
        for address, data in pages + compiled:
            cpu.mem_write(address, data)
        cpu.mem_write(0x207764, struct.pack('<HH', 9, 2))
        cpu.mem_write(0x207780, bytes([credits]))
        cpu.mem_write(0x207784, struct.pack('<I', RECORDS))
        cpu.mem_write(RECORDS + 20, struct.pack('<HH', 0x1234, mtu))
        cpu.mem_write(0x2077a0, bytes([2, 0, 2, 0, 0, 0, 0, 0]) + struct.pack('<I', SERVICES))
        cpu.mem_write(SERVICES + 28 + 12, struct.pack('<I', 0x01020304))
        packet = bytes(range(32)); cpu.mem_write(PACKET, packet)
        cpu.mem_write(0x203000, struct.pack('<II', length, 1))
        cpu.reg_write(UC_ARM_REG_SP, 0x203000); cpu.reg_write(UC_ARM_REG_LR, 0x1001)
        redzone = t.seed(cpu)
        calls, copies, transferred, freed, path = [], [], [], [], []
        effective = length if pointer else 0
        eligible = bool(valid and length <= mtu - 3 and credits and service < 2)
        success = bool(eligible and allocate and accepted)

        def hook(c, address, size, ignored):
            args = [c.reg_read(r) for r in REGS]
            if address == 0x81f6b4:
                assert args[:2] == [0x824d06, 0]
                t.returned(c, valid)
            elif address == 0x810e28:
                assert args[:3] == [9, effective, 5]
                calls.append('allocate'); t.returned(c, HEAP if allocate else 0)
            elif address == 0x3f848:
                assert args[:3] == [HEAP + 5, pointer, effective]
                payload = bytes(c.mem_read(pointer, effective)) if effective else b''
                if effective:
                    c.mem_write(HEAP + 5, payload)
                copies.append(payload.hex()); t.returned(c)
            elif address == 0x8113dc:
                assert args == [HEAP, 0x1234, 0x01020304, 0]
                stack = list(struct.unpack('<IIII', bytes(c.mem_read(c.reg_read(UC_ARM_REG_SP), 16))))
                assert stack == [4, effective, 5, 1]
                assert len(copies) == 1 and bytes(c.mem_read(HEAP + 5, effective)) == packet[:effective]
                transferred.append({'buffer': hex(HEAP), 'bytes': effective, 'payload': copies[0], 'native_submit_result': accepted})
                t.returned(c, accepted)
            elif address == 0x810e48:
                assert args[0] == HEAP; freed.append(hex(args[0])); t.returned(c)
            elif address == 0x5aa8:
                t.returned(c)
            elif address in (0x83c0d2, 0x4926, 0x81b8a8, 0x81be4c, 0x8216a8, 0x81bbd4, 0x81c416):
                path.append(hex(address))
            elif address == 0x1000:
                c.emu_stop()
            else:
                app = 0x826400 <= address and address + size <= 0x826400 + len(raw) - 0x450
                assert app or any(start <= address and address + size <= start + len(data) for start, data in pages + compiled), hex(address)

        cpu.hook_add(UC_HOOK_CODE, hook)
        for register, value in zip(REGS, [0, service, 4, pointer]):
            cpu.reg_write(register, value)
        cpu.emu_start(entry | 1, 0x1000, count=10000)
        assert cpu.reg_read(UC_ARM_REG_PC) == 0x1000
        assert cpu.reg_read(UC_ARM_REG_R0) == int(success), name
        assert cpu.mem_read(0x207780, 1)[0] == credits - int(success)
        assert len(calls) == int(eligible)
        assert len(copies) == len(transferred) == int(eligible and allocate)
        assert len(freed) == int(eligible and allocate and not accepted)
        assert bytes(cpu.mem_read(PACKET, 32)) == packet
        assert path == ['0x83c0d2', '0x4926', '0x81b8a8', '0x81be4c', '0x8216a8', '0x81bbd4', '0x81c416']
        t.preserved(cpu, redzone)
        if success:
            cpu.mem_write(PACKET, b'\xff' * 32)
            assert bytes(cpu.mem_read(HEAP + 5, effective)) == packet[:effective]
        results.append({'name': name, 'accepted': success, 'native_path': path,
                        'input_reuse_preserves_native_copy': success, 'transferred': transferred,
                        'freed_buffers': freed, 'credits_after': credits - int(success), 'passed': True})
    return results


def main():
    raw = t.ORIGINAL.read_bytes()
    assert hashlib.sha256(raw).hexdigest() == t.PIN
    pages, evidence = captured_pages()
    with tempfile.TemporaryDirectory(prefix='pwnring-gatt-') as directory:
        entry, compiled, obj_hash = compile_port(Path(directory))
        results = sends(raw, pages, entry, compiled)
    assert t.ORIGINAL.read_bytes() == raw
    sources = [Path(__file__), HERE / 'stock17_gatt.c', BASE / 'runtime-port/platform.h']
    report = {'checked_at_utc': datetime.now(timezone.utc).isoformat(), 'original_stock17_sha256': t.PIN,
              'current_unit': 'R11C_1304/XX:XX:XX:XX:XX:XX/RT11C_V1.0/RT11C_1.00.12_250610',
              'source_sha256': {str(p.relative_to(t.ROOT)): hashlib.sha256(p.read_bytes()).hexdigest() for p in sources},
              'compiled_object_sha256': obj_hash, 'pages': evidence, 'cases': len(results), 'results': results,
              'proof': 'Compiled runtime port -> stock17 wrapper -> captured ROM SystemCall -> current dispatcher -> native send -> byte result; caller data copied into separate allocation before submission/return',
              'substitutions': ['81f6b4 connection validator result', '810e28 allocation', '3f848 memcpy',
                                '8113dc submission return/ownership boundary', '810e48 free', '5aa8 log'],
              'source_binding_qualified': True, 'caller_buffer_lifetime_proven': True,
              'remote_delivery_or_callback_completion_proven': False, 'hardware_tested': False,
              'firmware_image_created': False, 'flash_ready': False}
    (HERE / 'gatt-send-checks.json').write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps({'cases': len(results), 'compiled_source_binding_qualified': True,
                      'caller_buffer_copied': True, 'flash_ready': False}))


if __name__ == '__main__':
    main()
