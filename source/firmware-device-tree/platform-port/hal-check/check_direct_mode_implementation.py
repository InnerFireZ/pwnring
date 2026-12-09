#!/usr/bin/env python3
"""Test captured RAM stores and resolver output width; no controller operations."""
import hashlib
import json
from pathlib import Path
import struct

from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_MODE_MCLASS, UC_HOOK_CODE
from unicorn.arm_const import (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2,
                               UC_ARM_REG_SP, UC_ARM_REG_LR, UC_ARM_REG_PC)

HERE = Path(__file__).resolve().parent
CAPTURES = HERE.parents[1] / 'stock-code-probe'
SPECS = [(0x81eb80, 'seventh-0081eb80.sample', 256,
          '5acbd1212f24b74ff585a61feb5c2c181e75f560867c8b519b150663951da3db'),
         (0x820080, 'seventh-00820080.sample', 128,
          'da0800ba4d30fb3fb6447b2cc90e3ccebf2cee6d650eb580cfda9271d575bb0b')]


def setup():
    cpu = Uc(UC_ARCH_ARM, UC_MODE_THUMB | UC_MODE_MCLASS)
    cpu.mem_map(0, 0x40000)
    cpu.mem_map(0x810000, 0x20000)
    cpu.mem_map(0x200000, 0x10000)
    for address, name, length, sha in SPECS:
        data = (CAPTURES / name).read_bytes()
        assert len(data) == length and hashlib.sha256(data).hexdigest() == sha
        cpu.mem_write(address, data)
    cpu.reg_write(UC_ARM_REG_SP, 0x203000)
    cpu.reg_write(UC_ARM_REG_LR, 0x1001)
    return cpu


def check_store(entry, target, width, values):
    results = []
    for value in values:
        cpu = setup()
        before = bytes(range(32))
        cpu.mem_write(target-8, before)
        expected = bytearray(before)
        expected[8:8+width] = value.to_bytes(width, 'little')
        visited = []

        def hook(emu, address, size, unused):
            if address == 0x1000:
                emu.emu_stop(); return
            assert entry <= address < entry+6, f'Unexpected instruction {address:#x}'
            visited.append(address)

        cpu.hook_add(UC_HOOK_CODE, hook)
        cpu.reg_write(UC_ARM_REG_R0, value)
        cpu.emu_start(entry | 1, 0x1000, count=20)
        assert bytes(cpu.mem_read(target-8, 32)) == bytes(expected)
        assert len(visited) == 3
        results.append({'entry': hex(entry), 'value': value, 'target': hex(target),
                        'write_bytes': width, 'passed': True})
    return results


def check_resolver_byte_store():
    results = []
    for first_lookup_matches in [False, True]:
        for type_byte in [0, 1]:
            cpu = setup()
            cpu.mem_write(0x202100, b'\xaa\xbb\xcc\xdd\xee\x40')
            identity = b'\x01\x02\x03\x04\x05\xc0'
            cpu.mem_write(0x202402, b'\x08')
            cpu.mem_write(0x202410, identity + bytes([type_byte]))
            cpu.mem_write(0x202300, b'\x55'*32)
            cpu.mem_write(0x202320, b'\xff'*12)
            cpu.reg_write(UC_ARM_REG_R0, 0x202100)
            cpu.reg_write(UC_ARM_REG_R1, 0x202308)
            cpu.reg_write(UC_ARM_REG_R2, 0x202324)
            lookups = []
            stopped = []

            def returned(emu):
                emu.reg_write(UC_ARM_REG_PC, emu.reg_read(UC_ARM_REG_LR))

            def hook(emu, address, size, unused):
                if address == 0x8200ea:
                    stopped.append(address)
                    emu.emu_stop(); return
                if address in [0x81e89c, 0x81e780]:
                    assert emu.reg_read(UC_ARM_REG_R0) == 0x202100
                    assert emu.reg_read(UC_ARM_REG_R1) == 1
                    lookups.append(address)
                    found = first_lookup_matches or address == 0x81e780
                    emu.reg_write(UC_ARM_REG_R0, 0x202400 if found else 0)
                    returned(emu); return
                if address == 0x3f848:
                    dst, src, count = [emu.reg_read(r) for r in
                                       [UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2]]
                    assert (dst, src, count) == (0x202308, 0x202410, 6)
                    emu.mem_write(dst, bytes(emu.mem_read(src, count)))
                    returned(emu); return
                assert 0x8200a4 <= address < 0x8200ea, f'Unread instruction {address:#x}'

            cpu.hook_add(UC_HOOK_CODE, hook)
            cpu.emu_start(0x8200a5, 0x1000, count=200)
            assert stopped == [0x8200ea]
            assert bytes(cpu.mem_read(0x202300, 32)) == b'\x55'*8 + identity + b'\x55'*18
            assert bytes(cpu.mem_read(0x202320, 12)) == b'\xff'*4 + bytes([type_byte]) + b'\xff'*7
            assert lookups == ([0x81e89c] if first_lookup_matches else [0x81e89c, 0x81e780])
            results.append({'first_lookup_matches': first_lookup_matches,
                            'type_byte': type_byte, 'output_type_write_bytes': 1,
                            'stop_before_unread_tail': '0x8200ea', 'passed': True})
    return results


def main():
    checks = check_store(0x81eb88, 0x207455, 1, [0, 1, 255])
    checks += check_store(0x820098, 0x207768, 4, [0, 0x82d003, 0x202101])
    checks += check_resolver_byte_store()
    report = {'checks': checks, 'passed': True,
              'direct_mode': 'Exactly three instructions store one byte at 0x207455; no queue drain, callback installation, lock, barrier, or completion event in this function.',
              'callback_registration': 'Exactly three instructions store the callback word at stock-owned 0x207768. The public flash wrapper separately writes stock-owned 0x20de14.',
              'resolver': 'Captured successful-prefix code copies six identity bytes and STRB writes one type byte. Lookups/memcpy are substituted. Return status, input/key object validity and unread tail are unverified.',
              'producer_ordering_verified': False, 'actual_controller_operations': False,
              'hardware_bindings_enabled': False, 'flash_ready': False}
    (HERE / 'direct-mode-implementation-checks.json').write_text(json.dumps(report, indent=2)+'\n')
    print(f'{len(checks)} measured-code cases PASS; producer ordering remains unverified')


if __name__ == '__main__':
    main()
