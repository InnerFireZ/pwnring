#!/usr/bin/env python3
"""Execute only preserved stock12/17 OTA size admission; never a flash writer."""
from pathlib import Path
import hashlib
import json
import struct
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_MODE_MCLASS, UC_HOOK_CODE
from unicorn.arm_const import (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R4,
    UC_ARM_REG_R5, UC_ARM_REG_R6, UC_ARM_REG_R7, UC_ARM_REG_SP,
    UC_ARM_REG_LR, UC_ARM_REG_PC)

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
BASE = 0x825fb0
SOURCES = (
    ('RT11C_1.00.12_250610.bin', 'cb9cc77ff9db034d36f302bb6b85617d36970455e6e7a7b3200917d4520e968a', 0x82e162),
    ('RT11C_1.00.17_251215.bin', '2d0f480efde36a17bdd1896020fff2a4f2b3105da72077b1d0b9664a29aaf1c2', 0x82e552),
)

def main():
    snapshots = []
    for name, pin, entry in SOURCES:
        path = ROOT / 'firmware/original/R11C_1304' / name
        raw = path.read_bytes()
        assert hashlib.sha256(raw).hexdigest() == pin
        word = lambda address: struct.unpack_from('<I', raw, address - BASE)[0]
        assert word(entry + 0x2ce) == 0x21851
        assert word(entry + 0x2d2) == 0x84e000
        assert word(0x826028) == 0x826000
        snapshots.append((name, pin, entry, raw, word(entry + 0x2ae) - 0x18))
    bodies = [raw[entry-BASE:entry-BASE+0x76] for _, _, entry, raw, _ in snapshots]
    assert bodies[0] == bodies[1]
    results = []
    for name, pin, entry, raw, context in snapshots:
        for kind in (1, 4):
            for size in (0x2800, len(snapshots[1][3]), 0x24050):
                cpu = Uc(UC_ARCH_ARM, UC_MODE_THUMB | UC_MODE_MCLASS)
                cpu.mem_map(0x820000, 0x30000)
                cpu.mem_write(BASE, raw)
                cpu.mem_map(0x200000, 0x10000)
                cpu.mem_map(0x1000, 0x1000)
                cpu.mem_write(0x1000, b'\x00\xbe')
                cpu.mem_write(0x201000, b'\x70\x47')
                source = bytes([kind]) + struct.pack('<IHH', size, 0x1357, 0x2468)
                cpu.mem_write(0x202000, source)
                cpu.mem_write(context-4, b'\xa5' * 32)
                cpu.mem_write(context+0x14, struct.pack('<I', 0x201001))
                before = bytes(cpu.mem_read(context-4, 32))
                saved = (UC_ARM_REG_R4, UC_ARM_REG_R5, UC_ARM_REG_R6, UC_ARM_REG_R7)
                for i, reg in enumerate(saved):
                    cpu.reg_write(reg, 0x12340000+i)
                cpu.reg_write(UC_ARM_REG_R0, 0x202000)
                cpu.reg_write(UC_ARM_REG_R1, 9)
                cpu.reg_write(UC_ARM_REG_SP, 0x203000)
                cpu.reg_write(UC_ARM_REG_LR, 0x1001)
                seen = []
                def hook(c, address, length, unused):
                    if address == 0x1000:
                        c.emu_stop()
                    elif address == 0x201000:
                        seen.append([c.reg_read(UC_ARM_REG_R0), c.reg_read(UC_ARM_REG_R1)])
                        c.reg_write(UC_ARM_REG_R0, 0xdeadbeef)
                        c.reg_write(UC_ARM_REG_PC, c.reg_read(UC_ARM_REG_LR))
                    else:
                        assert entry <= address < entry+0x76, hex(address)
                cpu.hook_add(UC_HOOK_CODE, hook)
                cpu.emu_start(entry | 1, 0, count=1000)
                assert cpu.reg_read(UC_ARM_REG_PC) == 0x1000
                assert cpu.reg_read(UC_ARM_REG_R0) == 0 and seen == [[2, 0]]
                assert cpu.reg_read(UC_ARM_REG_SP) == 0x203000
                assert [cpu.reg_read(r) for r in saved] == [0x12340000+i for i in range(4)]
                assert bytes(cpu.mem_read(0x202000, 9)) == source
                after = bytes(cpu.mem_read(context-4, 32))
                assert after[:4] == before[:4] and after[28:] == before[28:]
                assert bytes(cpu.mem_read(context, 16)) == bytes([kind, 2]) + struct.pack('<HHHII', 0x1357, 0x2468, 0, size, 0)
                results.append(dict(source=name, source_sha256=pin, entry=hex(entry), kind=kind, package_bytes=size, accepted=True))
    report = dict(checker_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        identical_admission_body_bytes=0x76, body_sha256=hashlib.sha256(bodies[0]).hexdigest(),
        cases=results, minimum_package_bytes=0x2800, maximum_package_bytes=0x24050,
        substitutions=['RAM context and input initialized in isolated emulator', 'ACK callback captures arguments; arbitrary return'],
        established='Preserved stock12 and stock17 admit these valid image sizes using identical routine bytes',
        not_established=['flash writing', 'whole-image validation', 'loader/boot compatibility', 'physical recovery'],
        firmware_modified=False, hardware_tested=False, flash_ready=False)
    (HERE / 'source-admission-checks.json').write_text(json.dumps(report, indent=2)+'\n')
    print(f'PASS: {len(results)} native valid-size admission cases; identical118-byte body; no flash/boot execution')

if __name__ == '__main__':
    main()
