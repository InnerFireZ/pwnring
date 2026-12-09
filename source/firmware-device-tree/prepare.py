#!/usr/bin/env python3
"""Validate the exact R11C base and emulate its RAM initialization. No device IO/OTA."""
import argparse
import hashlib
import json
from pathlib import Path
import struct

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
ORIGINAL = ROOT / 'firmware/original/R11C_1304/RT11C_1.00.17_251215.bin'
SHA256 = '2d0f480efde36a17bdd1896020fff2a4f2b3105da72077b1d0b9664a29aaf1c2'
BIAS = 0x825fb0


def validate(raw):
    if hashlib.sha256(raw).hexdigest() != SHA256:
        raise ValueError('Unrecognized R11C base; no artifact generated')
    assert len(raw) == 135708 and raw[:4] == bytes.fromhex('e5c3bd81')
    assert raw[0x10:0x30].split(b'\0', 1)[0] == b'RT11C_1.00.17_251215'
    assert raw[0x30:0x50].split(b'\0', 1)[0] == b'RT11C_V1.0'
    assert struct.unpack_from('<III', raw, 4) == (len(raw)-80, len(raw)-80, sum(raw[80:]) & 0xffffffff)
    assert struct.unpack_from('<I', raw, 0x58)[0] == len(raw)-0x450
    assert struct.unpack_from('<I', raw, 0x6c)[0] == 0x826400
    assert struct.unpack_from('<I', raw, 0x78)[0] == 0x826000


def initialize(raw):
    from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_MODE_MCLASS, UC_HOOK_CODE
    from unicorn.arm_const import UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_SP
    validate(raw)
    emu = Uc(UC_ARCH_ARM, UC_MODE_THUMB | UC_MODE_MCLASS)
    emu.mem_map(0, 0x40000)
    emu.mem_map(0x820000, 0x30000)
    emu.mem_map(0x200000, 0x20000)
    emu.mem_write(0x200000, b'\xa5' * 0x20000)
    emu.mem_write(0x826400, raw[0x450:])
    events = []

    def hook(cpu, address, size, ignored):
        if address == 0x1000:
            cpu.emu_stop()
            return
        if address == 0x83c008:
            # Substitute only server registration; execute the vendor's UART wrapper.
            pointer = cpu.reg_read(UC_ARM_REG_R0)
            assert 0x202000 <= pointer < 0x203000
            cpu.mem_write(pointer, b'\x01')
            cpu.reg_write(UC_ARM_REG_R0, 1)
            cpu.reg_write(UC_ARM_REG_PC, cpu.reg_read(UC_ARM_REG_LR))
            events.append({'kind': 'modeled_server_registration'})
            return
        if address >= 0x40000:
            return
        dest, source, count = [cpu.reg_read(r) for r in (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2)]
        if address == 0x3f848:
            if not (0x207c00 <= dest <= dest+count <= 0x216000 and count <= len(raw)):
                raise ValueError('Unexpected stock copy destination/size')
            if count and not 0x826400 <= source <= source+count <= BIAS+len(raw):
                raise ValueError('Unexpected stock copy source')
            if count:
                cpu.mem_write(dest, bytes(cpu.mem_read(source, count)))
            events.append({'kind': 'copy', 'destination': dest, 'source': source, 'bytes': count})
        elif address == 0x3f914:
            if not (0x207c00 <= dest <= dest+source <= 0x216000):
                raise ValueError('Unexpected stock zero range')
            if source:
                cpu.mem_write(dest, bytes(source))
            events.append({'kind': 'zero', 'destination': dest, 'bytes': source})
        elif address == 0x3f7a8:
            assert count == 8
            left, right = bytes(cpu.mem_read(dest, count)), bytes(cpu.mem_read(source, count))
            cpu.reg_write(UC_ARM_REG_R0, 0 if left == right else (1 if left > right else 0xffffffff))
        else:
            raise ValueError('Unmodeled ROM call: ' + hex(address))
        cpu.reg_write(UC_ARM_REG_PC, cpu.reg_read(UC_ARM_REG_LR))

    emu.hook_add(UC_HOOK_CODE, hook)

    def call(address, argument=0):
        emu.reg_write(UC_ARM_REG_SP, 0x203000)
        emu.reg_write(UC_ARM_REG_LR, 0x1001)
        emu.reg_write(UC_ARM_REG_R0, argument)
        emu.emu_start(address | 1, 0x1000, count=10000)
        assert emu.reg_read(UC_ARM_REG_PC) == 0x1000, 'Initialization did not return within budget'

    call(0x826450)
    assert events == [
        {'kind': 'copy', 'destination': 0x207c00, 'source': 0x8465b0, 'bytes': 0x8b0},
        {'kind': 'copy', 'destination': 0x2084b0, 'source': 0x846e60, 'bytes': 0x2a4},
        {'kind': 'zero', 'destination': 0x208754, 'bytes': 0x5814},
    ]
    assert bytes(emu.mem_read(0x208754, 0x5814)) == bytes(0x5814)
    assert bytes(emu.mem_read(0x207bfc, 4)) == b'\xa5'*4
    assert bytes(emu.mem_read(0x20df68, 4)) == b'\xa5'*4
    call(0x826470)
    assert all(e['bytes'] == 0 for e in events[3:])
    call(0x8269e4, 0)
    assert bytes(emu.mem_read(0x20df68, 0xc8)) == raw[0x847104-BIAS:0x8471cc-BIAS]
    assert bytes(emu.mem_read(0x208a2f, 8)) == b'BootOnce'
    before = len(events)
    call(0x8269e4, 0)
    assert len(events) == before, 'Same overlay unnecessarily reloaded'
    before = bytes(emu.mem_read(0x207c00, 0x6440))
    call(0x8269e4, 3)
    assert bytes(emu.mem_read(0x207c00, 0x6440)) == before, 'Invalid overlay changed RAM'
    assert bytes(emu.mem_read(0x20e030, 16)) == b'\xa5'*16
    assert bytes(emu.mem_read(0x209c10, 4)) == bytes(4)
    neighbors = bytes(emu.mem_read(0x209c0c, 12))
    call(0x82dc78, 0x82d065)
    assert int.from_bytes(emu.mem_read(0x209c10, 4), 'little') == 0x82d065
    after = bytes(emu.mem_read(0x209c0c, 12))
    assert neighbors[:4] == after[:4] and neighbors[8:] == after[8:]
    return bytes(emu.mem_read(0x207c00, 0x6368)), bytes(emu.mem_read(0x20df68, 0xc8)), events


def analysis_elf(raw, ram, boot):
    # These are analysis mappings of bytes copied by stock startup, not firmware edits.
    sections = [('.text', 0x826400, raw[0x450:], 6, 5),
                ('.app_data', 0x207c00, ram, 3, 6),
                ('.boot_once', 0x20df68, boot, 6, 5)]
    strings = b'\0' + b''.join(name.encode()+b'\0' for name, *_ in sections) + b'.shstrtab\0'
    header_bytes = 52 + len(sections)*32
    offset = (header_bytes+15) & ~15
    records = []
    payload = bytearray(offset)
    for name, address, data, flags, permissions in sections:
        records.append((name, address, offset, len(data), flags, permissions))
        payload.extend(data)
        offset += len(data)
        padding = (-offset) % 4
        payload.extend(bytes(padding)); offset += padding
    strings_at = offset
    payload.extend(strings); offset += len(strings)
    table = (offset+3) & ~3
    payload.extend(bytes(table-len(payload) + 40*(len(records)+2)))
    ident = b'\x7fELF\x01\x01\x01' + bytes(9)
    struct.pack_into('<16sHHIIIIIHHHHHH', payload, 0, ident, 2, 40, 1, 0x826401,
                     52, table, 0x05000000, 52, 32, len(records), 40, len(records)+2, len(records)+1)
    for i, (name, address, at, size, flags, permissions) in enumerate(records):
        struct.pack_into('<IIIIIIII', payload, 52+i*32, 1, at, address, address, size, size, permissions, 4)
        struct.pack_into('<IIIIIIIIII', payload, table+(i+1)*40,
                         strings.index(name.encode()), 1, flags, address, at, size, 0, 0, 4, 0)
    struct.pack_into('<IIIIIIIIII', payload, table+(len(records)+1)*40,
                     strings.index(b'.shstrtab'), 3, 0, 0, strings_at, len(strings), 0, 0, 1, 0)
    for _, address, at, size, _, _ in records:
        expected = raw[0x450:] if address == 0x826400 else ram if address == 0x207c00 else boot
        assert bytes(payload[at:at+size]) == expected
    return bytes(payload)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--self-test', action='store_true')
    args = parser.parse_args()
    raw = ORIGINAL.read_bytes()
    validate(raw)
    ram, boot, events = initialize(raw)
    elf = analysis_elf(raw, ram, boot)
    for index in (0x10, 0x30, 0x58, 0x450, len(raw)-1):
        corrupted = bytearray(raw); corrupted[index] ^= 1
        try:
            validate(corrupted)
        except ValueError:
            pass
        else:
            raise AssertionError('Changed base was accepted')
    report = {'original_sha256': SHA256, 'analysis_elf_sha256': hashlib.sha256(elf).hexdigest(),
              'ram_initialization': events, 'boot_once_address': '0x20df68',
              'boot_once_bytes': len(boot), 'tests': 'PASS: compiled stock RAM initialization, initialized copies, BSS, overlay loading/idempotence, invalid overlay, redzones and corrupt-base rejection',
              'modeled_rom': ['memcpy@0x3f848', 'zero@0x3f914', 'memcmp@0x3f7a8'],
              'modeled_stack': ['server_register@0x83c008 succeeds; radio not executed'],
              'stock_uart_registration': {'wrapper': '0x82dc78', 'callback_slot': '0x209c10',
                                          'initialized_value': '0x82d065', 'neighbors_preserved': True},
              'full_boot_emulated': False, 'hardware_tested': False,
              'firmware_images_created': False, 'flash_ready': False}
    if not args.self_test:
        (HERE/'RT11C_1.00.17_registered-analysis.elf').write_bytes(elf)
        (HERE/'stock-initialization.json').write_text(json.dumps(report, indent=2)+'\n')
    assert hashlib.sha256(ORIGINAL.read_bytes()).hexdigest() == SHA256
    print(json.dumps(report, indent=2))


if __name__ == '__main__':
    main()
