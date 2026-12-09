#!/usr/bin/env python3
"""Check stock application finalization in isolated RAM; no updater/ROM calls."""
import hashlib
import json
from pathlib import Path
import struct

from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_MODE_MCLASS, UC_HOOK_CODE
from unicorn.arm_const import (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R4,
    UC_ARM_REG_SP, UC_ARM_REG_LR, UC_ARM_REG_PC)

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
BASE = 0x825fb0
SOURCES = (
    ('RT11C_1.00.12_250610.bin',
     'cb9cc77ff9db034d36f302bb6b85617d36970455e6e7a7b3200917d4520e968a'),
    ('RT11C_1.00.17_251215.bin',
     '2d0f480efde36a17bdd1896020fff2a4f2b3105da72077b1d0b9664a29aaf1c2'),
)
BODY_PIN = 'e486943c89a33d0b3519638c57d58bb522066450141991f505787bfd9501abfe'


def main():
    snapshots = []
    for name, pin in SOURCES:
        raw = (ROOT / 'firmware/original/R11C_1304' / name).read_bytes()
        assert hashlib.sha256(raw).hexdigest() == pin
        snapshots.append((name, pin, raw))
    reference = snapshots[1][2][0x82e722-BASE:0x82e75e-BASE]
    assert len(reference) == 60 and hashlib.sha256(reference).hexdigest() == BODY_PIN
    cases = []
    for name, pin, raw in snapshots:
        offset = raw.find(reference)
        assert offset >= 0 and raw.find(reference, offset+1) == -1
        entry = offset + BASE
        # Derive the literal address from the actual Thumb LDR, not a version delta.
        instruction = struct.unpack_from('<H', reference)[0]
        assert instruction & 0xff00 == 0x4800
        literal = ((entry+4) & ~3) + (instruction & 0xff)*4
        context = struct.unpack_from('<I', raw, literal-BASE)[0] - 0x18
        package_bytes = len(snapshots[1][2])
        for label, phase, transferred, result in (
            ('complete stock17 transfer', 3, package_bytes-80, 0),
            ('ordinary incomplete transfer', 3, package_bytes-80-1024, 1),
            ('information received, no data phase', 2, 0, 3),
        ):
            cpu = Uc(UC_ARCH_ARM, UC_MODE_THUMB | UC_MODE_MCLASS)
            cpu.mem_map(0x820000, 0x30000)
            cpu.mem_write(BASE, raw)
            cpu.mem_map(0x200000, 0x10000)
            cpu.mem_map(0x1000, 0x1000)
            cpu.mem_write(0x1000, b'\x00\xbe')
            cpu.mem_write(0x201000, b'\x70\x47')
            before = bytearray(b'\xa5'*32)
            before[5] = phase
            struct.pack_into('<II', before, 12, package_bytes, transferred)
            struct.pack_into('<I', before, 24, 0x201001)
            cpu.mem_write(context-4, bytes(before))
            cpu.reg_write(UC_ARM_REG_R4, 0x12345678)
            cpu.reg_write(UC_ARM_REG_SP, 0x203000)
            cpu.reg_write(UC_ARM_REG_LR, 0x1001)
            callbacks = []

            def hook(c, address, length, unused):
                if address == 0x1000:
                    c.emu_stop()
                elif address == 0x201000:
                    callbacks.append([c.reg_read(UC_ARM_REG_R0),
                                      c.reg_read(UC_ARM_REG_R1)])
                    c.reg_write(UC_ARM_REG_R0, 0xdeadbeef)
                    c.reg_write(UC_ARM_REG_PC, c.reg_read(UC_ARM_REG_LR))
                else:
                    assert entry <= address < entry+60, hex(address)

            cpu.hook_add(UC_HOOK_CODE, hook)
            cpu.emu_start(entry | 1, 0, count=1000)
            assert cpu.reg_read(UC_ARM_REG_PC) == 0x1000
            assert cpu.reg_read(UC_ARM_REG_R0) == result
            assert callbacks == [[4, result]]
            assert cpu.reg_read(UC_ARM_REG_SP) == 0x203000
            assert cpu.reg_read(UC_ARM_REG_R4) == 0x12345678
            expected = bytearray(before)
            if result == 0:
                expected[5] = 4
            assert bytes(cpu.mem_read(context-4, 32)) == bytes(expected)
            cases.append(dict(source=name, source_sha256=pin, entry=hex(entry),
                              context=hex(context), case=label, result=result))
    report = dict(checker_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        identical_body_bytes=60, body_sha256=BODY_PIN, cases=cases,
        substitutions=['RAM context initialized with ordinary transfer counters',
                       'ACK callback captures arguments and returns arbitrary R0'],
        established='Both original applications have the same phase/byte-count finalization routine',
        not_established=['full updater dispatch/transfer integrity',
                         'whole-image checksum or commit validation elsewhere',
                         'reset/loader copy/custom boot compatibility', 'physical recovery'],
        firmware_modified=False, hardware_tested=False, flash_ready=False)
    (HERE / 'app-finalize-checks.json').write_text(json.dumps(report, indent=2)+'\n')
    print(f'PASS: {len(cases)} ordinary-transfer finalization cases; identical 60-byte routine; no writer/ROM/reset')


if __name__ == '__main__':
    main()
