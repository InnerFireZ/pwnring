#!/usr/bin/env python3
"""Bounded original initializer/readset proof with declared clear substitution."""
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
CODE = ((0x83f5c8, 0x83f5ec), (0x83f83c, 0x83f8b6),
        (0x83f98c, 0x83f9a2), (0x83fa04, 0x83fa0a), (0x83d592, 0x83d700))
WRITES = ((0x20859a, 0x20859e), (0x2085a4, 0x2085a8),
          (0x20dbdf, 0x20dbe0), (0x208658, 0x208659))


def main():
    raw = (ROOT / 'firmware/original/R11C_1304/RT11C_1.00.17_251215.bin').read_bytes()
    assert hashlib.sha256(raw).hexdigest() == PIN
    assert struct.unpack_from('<II', raw, 0x83f5ec-BIAS) == (0x20dbe8, 0x208598)
    assert struct.unpack_from('<I', raw, 0x83fa0c-BIAS)[0] == 0x208658
    cases = []
    for pattern in (0, 0x37, 0xa5):
        cpu = Uc(UC_ARCH_ARM, UC_MODE_THUMB | UC_MODE_MCLASS)
        cpu.mem_map(0x820000, 0x30000)
        cpu.mem_write(BIAS, raw)
        cpu.mem_map(0x200000, 0x10000)
        cpu.mem_write(0x200000, bytes([pattern])*0x10000)
        cpu.mem_map(0x1000, 0x1000)
        cpu.mem_write(0x1000, b'\x00\xbe')
        cpu.mem_map(0x3f000, 0x1000)
        cpu.mem_write(0x3f918, b'\x00\xbe')  # Fixture trap; callback models clear before execution.
        cpu.reg_write(UC_ARM_REG_SP, 0x203000)
        cpu.reg_write(UC_ARM_REG_LR, 0x1001)
        saved = (UC_ARM_REG_R4, UC_ARM_REG_R5, UC_ARM_REG_R6, UC_ARM_REG_R7,
                 UC_ARM_REG_R8, UC_ARM_REG_R9, UC_ARM_REG_R10, UC_ARM_REG_R11)
        for index, register in enumerate(saved):
            cpu.reg_write(register, 0x12340000+index)
        calls, writes = [], []

        def code(c, address, size, unused):
            if address == 0x1000:
                c.emu_stop()
                return
            if address == 0x3f918:
                args = [c.reg_read(UC_ARM_REG_R0), c.reg_read(UC_ARM_REG_R1)]
                assert args == [0x20dbe8, 0x15c]
                calls.append(dict(boundary='declared memclr4', arguments=args))
                c.mem_write(args[0], bytes(args[1]))
                c.reg_write(UC_ARM_REG_R0, 0xdeadbeef)
                c.reg_write(UC_ARM_REG_PC, c.reg_read(UC_ARM_REG_LR))
                return
            assert any(a <= address < z for a, z in CODE), hex(address)

        def memory(c, access, address, size, value, unused):
            if 0x202f20 <= address and address+size <= 0x203000:
                return
            if access == UC_MEM_WRITE:
                assert any(a <= address and address+size <= z for a, z in WRITES), hex(address)
                writes.append(dict(address=hex(address), bytes=size, value=value))
            else:
                assert 0x820000 <= address and address+size <= 0x850000, (
                    'unexpected application-state read', hex(address))

        cpu.hook_add(UC_HOOK_CODE, code)
        cpu.hook_add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, memory)
        cpu.emu_start(0x83f5c9, 0, count=3000)
        assert cpu.reg_read(UC_ARM_REG_PC) == 0x1000 and len(calls) == 1
        assert cpu.reg_read(UC_ARM_REG_SP) == 0x203000
        assert [cpu.reg_read(r) for r in saved] == [0x12340000+i for i in range(8)]
        assert bytes(cpu.mem_read(0x20dbe8, 0x15c)) == bytes(0x15c)
        assert bytes(cpu.mem_read(0x20859a, 4)) == bytes([15, 170, 70, 0])
        assert struct.unpack('<I', cpu.mem_read(0x2085a4, 4))[0] == 113
        assert bytes(cpu.mem_read(0x20dbdf, 1)) == b'\x02'
        assert bytes(cpu.mem_read(0x208658, 1)) == b'\x01'
        assert bytes(cpu.mem_read(0x20dbe1, 2)) == bytes([pattern])*2
        assert bytes(cpu.mem_read(0x20dbe4, 4)) == bytes([pattern])*4
        assert bytes(cpu.mem_read(0x202f00, 32)) == bytes([pattern])*32
        assert bytes(cpu.mem_read(0x203000, 32)) == bytes([pattern])*32
        cases.append(dict(initial_pattern=pattern, calls=calls, native_global_writes=writes,
                          no_application_state_read=True, saved_registers_sp_guards_preserved=True))
    report = dict(original_sha256=PIN,
                  checker_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                  initializer_entry='0x83f5c8', cases=cases,
                  code_pins=[dict(start=hex(a), end=hex(z),
                                 sha256=hashlib.sha256(raw[a-BIAS:z-BIAS]).hexdigest())
                             for a, z in CODE],
                  substitution='ROM memclr4 recorded and modeled; body not executed; arbitrary R0 return',
                  actual_native_division=True, qualified_reclaim_bytes=0,
                  flash_ready=False)
    (HERE / 'initializer-checks.json').write_text(json.dumps(report, indent=2)+'\n')
    print('PASS:3 original initializer cases; no application-state reads; exact writes/clear preserved')


if __name__ == '__main__':
    main()
