#!/usr/bin/env python3
"""Check the actual stock vector installer and ordinary GPIO IRQ callback route."""
from pathlib import Path
import hashlib
import json
import struct
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_MODE_MCLASS, UC_HOOK_CODE
from unicorn.arm_const import (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2,
    UC_ARM_REG_R4, UC_ARM_REG_R5, UC_ARM_REG_R6, UC_ARM_REG_R7,
    UC_ARM_REG_SP, UC_ARM_REG_LR, UC_ARM_REG_PC)

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SOURCE = ROOT / 'firmware/original/R11C_1304/RT11C_1.00.17_251215.bin'
PIN = '2d0f480efde36a17bdd1896020fff2a4f2b3105da72077b1d0b9664a29aaf1c2'

def main():
    raw = SOURCE.read_bytes()
    assert hashlib.sha256(raw).hexdigest() == PIN
    word = lambda a: struct.unpack_from('<I', raw, a-0x825fb0)[0]
    assert (word(0x8471b0), word(0x8471b4), word(0x8471b8)) == (0x8464c8, 0xe8, 0xe000ed00)
    assert (word(0x8464c8), word(0x8464cc), word(0x846508)) == (0x203800, 0x826401, 0x830869)
    assert word(0x845e90) == 0x83b5ed and word(0x83b6f4) == 0x845e80
    app = struct.unpack('<58I', raw[0x8464c8-0x825fb0:0x8465b0-0x825fb0])
    assert app[16] == 0x830869
    default, rom_default = word(0x8471bc), word(0x8471c0)
    assert default == 0x838b4d and rom_default == 0x47e7
    results = []
    for fill in (rom_default, 0x12345679):
        cpu = Uc(UC_ARCH_ARM, UC_MODE_THUMB | UC_MODE_MCLASS)
        cpu.mem_map(0x820000, 0x30000)
        cpu.mem_write(0x825fb0, raw)
        cpu.mem_map(0x630000, 0x10000)
        cpu.mem_map(0x200000, 0x10000)
        cpu.mem_map(0x1000, 0x1000)
        cpu.mem_map(0xe000e000, 0x1000)
        cpu.mem_write(0x1000, b'\x00\xbe')
        cpu.mem_write(0x200000, struct.pack('<58I', *([fill]*58))+b'\xa5'*16)
        cpu.mem_write(0xe000ed08, struct.pack('<I', 0x200000))
        registers = (UC_ARM_REG_R4, UC_ARM_REG_R5, UC_ARM_REG_R6, UC_ARM_REG_R7)
        for i, r in enumerate(registers):
            cpu.reg_write(r, 0x56780000+i)
        cpu.reg_write(UC_ARM_REG_SP, 0x203000)
        cpu.reg_write(UC_ARM_REG_LR, 0x1001)
        copies = []
        def hook(c, address, length, unused):
            if address == 0x1000:
                c.emu_stop()
                return
            if address in (0x639444, 0x63f006, 0x63ec44):
                if address == 0x639444:
                    dest, source, count = (c.reg_read(r) for r in (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2))
                    assert 0x202f00 <= dest < dest+count <= 0x203000
                    assert 0x8456a4 <= source < source+count <= 0x84578c
                    c.mem_write(dest, bytes(c.mem_read(source, count)))
                    copies.append(count)
                else:
                    c.reg_write(UC_ARM_REG_R0, 0x76543210)
                c.reg_write(UC_ARM_REG_PC, c.reg_read(UC_ARM_REG_LR))
            else:
                assert 0x847104 <= address < 0x8471b0, hex(address)
        cpu.hook_add(UC_HOOK_CODE, hook)
        cpu.emu_start(0x847105, 0, count=5000)
        assert cpu.reg_read(UC_ARM_REG_PC) == 0x1000 and copies == [64, 168]
        expected = [value if i >= 2 and ((value != default and value != 0) or (value == default and fill == rom_default)) else fill for i, value in enumerate(app)]
        assert list(struct.unpack('<58I', cpu.mem_read(0x200000, 0xe8))) == expected
        assert struct.unpack('<I', cpu.mem_read(0x200040, 4))[0] == 0x830869
        assert bytes(cpu.mem_read(0x2000e8, 16)) == b'\xa5'*16
        assert cpu.reg_read(UC_ARM_REG_SP) == 0x203000
        assert [cpu.reg_read(r) for r in registers] == [0x56780000+i for i in range(4)]
        assert bytes(cpu.mem_read(0x825fb0, len(raw))) == raw
        results.append(dict(initial_vector_word=hex(fill), all_58_vector_slots_checked=True, system_vector='0x830869', passed=True))
    report = dict(stock_sha256=PIN, checker_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        native_installer='0x847104', source_vector='0x8464c8', runtime_vector='0x200000',
        vector_index=16, gpio_context='System IRQ', gpio_route=['0x830868', 'table+0x10 at0x845e90', '0x83b5ec', '0x83b5ce', '0x83b53c'],
        cases=results, substitutions=['RAM vectors and VTOR initialized locally', 'memcpy and logging only'],
        not_proved=['actual hardware interrupt delivery', 'timer callback context', 'clock API legality before scheduler start', 'complete input adapter'],
        hardware_tested=False, firmware_modified=False, flash_ready=False)
    (HERE / 'irq-vector-checks.json').write_text(json.dumps(report, indent=2)+'\n')
    print('PASS:2 native vector-install cases;58slots each;System IRQ reaches ordinary GPIO callback;no device IO')

if __name__ == '__main__':
    main()
