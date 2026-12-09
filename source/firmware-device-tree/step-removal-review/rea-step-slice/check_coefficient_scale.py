#!/usr/bin/env python3
"""Execute the original coefficient scale helper, with synthetic RAM only."""
from pathlib import Path
import hashlib
import json
import struct
from unicorn import (Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_MODE_MCLASS,
                     UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE, UC_MEM_WRITE)
from unicorn.arm_const import *

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]
PIN = '2d0f480efde36a17bdd1896020fff2a4f2b3105da72077b1d0b9664a29aaf1c2'
BIAS = 0x825fb0


def main():
    raw = (ROOT / 'firmware/original/R11C_1304/RT11C_1.00.17_251215.bin').read_bytes()
    assert hashlib.sha256(raw).hexdigest() == PIN
    assert struct.unpack_from('<III', raw, 0x83e940-BIAS) == (3750, 2550, 3000)
    results = []
    executed = set()
    for magnitude in (-4000, -3751, -3750, -3000, -2550, -2549, 0,
                      2549, 2550, 3000, 3750, 3751, 4000):
        cpu = Uc(UC_ARCH_ARM, UC_MODE_THUMB | UC_MODE_MCLASS)
        cpu.mem_map(0x820000, 0x30000)
        cpu.mem_write(BIAS, raw)
        cpu.mem_map(0x200000, 0x10000)
        cpu.mem_map(0x1000, 0x1000)
        cpu.mem_write(0x1000, b'\x00\xbe')
        cpu.mem_write(0x20dc28, struct.pack('<i', magnitude))
        cpu.mem_write(0x202f00, b'\x5a'*32)
        cpu.mem_write(0x203000, b'\xa6'*32)
        saved = (UC_ARM_REG_R4, UC_ARM_REG_R5, UC_ARM_REG_R6, UC_ARM_REG_R7,
                 UC_ARM_REG_R8, UC_ARM_REG_R9, UC_ARM_REG_R10, UC_ARM_REG_R11)
        for index, register in enumerate(saved):
            cpu.reg_write(register, 0x12340000+index)
        cpu.reg_write(UC_ARM_REG_SP, 0x203000)
        cpu.reg_write(UC_ARM_REG_LR, 0x1001)

        def code(c, address, size, unused):
            if address == 0x1000:
                c.emu_stop()
                return
            assert any(a <= address < z for a, z in (
                (0x83e918, 0x83e93e), (0x83f594, 0x83f5a0),
                (0x83d592, 0x83d700))), hex(address)
            executed.add(address)

        def memory(c, access, address, size, value, unused):
            stack = 0x202f20 <= address and address+size <= 0x203000
            if access == UC_MEM_WRITE:
                assert stack, ('non-stack write', hex(address))
            else:
                assert stack or 0x820000 <= address < 0x850000 or (
                    0x20dc28 <= address and address+size <= 0x20dc2c), hex(address)

        cpu.hook_add(UC_HOOK_CODE, code)
        cpu.hook_add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, memory)
        cpu.emu_start(0x83e919, 0, count=2000)
        expected = max(85, min(125, abs(magnitude)*100//3000))
        assert cpu.reg_read(UC_ARM_REG_PC) == 0x1000
        assert cpu.reg_read(UC_ARM_REG_R0) == expected
        assert cpu.reg_read(UC_ARM_REG_SP) == 0x203000
        assert [cpu.reg_read(r) for r in saved] == [0x12340000+i for i in range(8)]
        assert bytes(cpu.mem_read(0x202f00, 32)) == b'\x5a'*32
        assert bytes(cpu.mem_read(0x203000, 32)) == b'\xa6'*32
        assert bytes(cpu.mem_read(0x20dc28, 4)) == struct.pack('<i', magnitude)
        results.append(dict(magnitude=magnitude, result=expected))
    report = dict(original_sha256=PIN,
                  checker_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                  entry='0x83e918', code_end_exclusive='0x83e93e',
                  helper_code_sha256=hashlib.sha256(raw[0x83e918-BIAS:0x83e93e-BIAS]).hexdigest(),
                  cases=results, actual_native_arithmetic=True,
                  instruction_addresses=[hex(a) for a in sorted(executed)],
                  observed_data_read='synthetic signed word20dc28 plus original literals',
                  observed_writes='scratch stack only',
                  no_peripheral_or_rom_code=True, flash_ready=False)
    (HERE / 'coefficient-scale-checks.json').write_text(json.dumps(report, indent=2)+'\n')
    print('PASS:13 original coefficient-helper cases; actual getter/division; stack writes only')


if __name__ == '__main__':
    main()
