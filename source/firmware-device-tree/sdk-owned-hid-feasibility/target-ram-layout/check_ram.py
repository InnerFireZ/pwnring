#!/usr/bin/env python3
"""Execute only the original APP argument setup; stop before the ROM call."""
from pathlib import Path
import hashlib
import json
import struct
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_MCLASS
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_MODE_MCLASS, UC_HOOK_CODE, UC_HOOK_MEM_WRITE
from unicorn.arm_const import UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_PC, UC_ARM_REG_SP, UC_ARM_REG_PRIMASK

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]
BIAS = 0x825fb0
PINS = {
    'RT11C_1.00.12_250610.bin': 'cb9cc77ff9db034d36f302bb6b85617d36970455e6e7a7b3200917d4520e968a',
    'RT11C_1.00.17_251215.bin': '2d0f480efde36a17bdd1896020fff2a4f2b3105da72077b1d0b9664a29aaf1c2',
}
SDK_MAP = Path('/tmp/orbit-r11c-sdk-reference/vendor/realtek/BEE3_SDK_V1.4.1/sdk/board/evb/ble_peripheral/gcc/build/app.map')


def main():
    mapping = SDK_MAP.read_bytes()
    assert b'0x00004a79                        update_ram_layout = 0x4a79' in mapping
    decoder = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
    images = []
    for name, pin in PINS.items():
        raw = (ROOT / 'firmware/original/R11C_1304' / name).read_bytes()
        assert hashlib.sha256(raw).hexdigest() == pin
        assert raw[0x826400-BIAS:0x826404-BIAS] == bytes.fromhex('00480047')
        entry = struct.unpack_from('<I', raw, 0x826404-BIAS)[0]
        assert entry & 1
        entry &= ~1
        ins = list(decoder.disasm(raw[entry-BIAS:entry-BIAS+256], entry))
        calls = [i for i, x in enumerate(ins) if x.mnemonic == 'bl' and x.op_str == '#0x4a78']
        assert len(calls) == 1
        stop = calls[0]
        starts = [i for i in range(stop) if ins[i].mnemonic == 'movs' and ins[i].op_str == 'r2, #0']
        assert starts
        start = starts[-1]
        setup = ins[start:stop]
        assert all(x.size == 2 and x.mnemonic in ('movs', 'ldr', 'str', 'lsls') for x in setup)
        # The preceding original PC-relative load supplies the metadata-store address.
        previous = ins[start-1]
        word = struct.unpack('<H', previous.bytes)[0]
        assert word & 0xf800 == 0x4800 and (word >> 8) & 7 == 1
        literal = ((previous.address + 4) & ~3) + (word & 255) * 4
        initial_r1 = struct.unpack_from('<I', raw, literal-BIAS)[0]
        assert 0x200000 <= initial_r1 <= 0x21fffc
        cases = []
        for fill, seed, mask in ((0xa5, 0x12345678, 0), (0x5a, 0x87654321, 1)):
            cpu = Uc(UC_ARCH_ARM, UC_MODE_THUMB | UC_MODE_MCLASS)
            cpu.mem_map(0x820000, 0x40000)
            cpu.mem_write(BIAS, raw)
            cpu.mem_map(0x200000, 0x20000)
            cpu.mem_write(0x200000, bytes([fill]) * 0x20000)
            cpu.reg_write(UC_ARM_REG_R0, seed)
            cpu.reg_write(UC_ARM_REG_R1, initial_r1)
            cpu.reg_write(UC_ARM_REG_R2, seed)
            cpu.reg_write(UC_ARM_REG_SP, 0x203800)
            cpu.reg_write(UC_ARM_REG_PRIMASK, mask)
            executed, writes = [], []
            def code(uc, address, size, data):
                assert ins[start].address <= address < ins[stop].address
                executed.append(address)
            def write(uc, access, address, size, value, data):
                assert 0x200000 <= address <= 0x21fffc and size == 4
                writes.append(address)
            cpu.hook_add(UC_HOOK_CODE, code)
            cpu.hook_add(UC_HOOK_MEM_WRITE, write)
            cpu.emu_start(ins[start].address | 1, ins[stop].address, count=50)
            args = [cpu.reg_read(r) for r in (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2)]
            assert args == [0x7000, 0x7400, 0]
            assert cpu.reg_read(UC_ARM_REG_PC) == ins[stop].address
            assert cpu.reg_read(UC_ARM_REG_PRIMASK) == mask
            assert len(executed) == len(setup) and len(writes) == 3
            cases.append(dict(ram_fill=fill, prior_mask=mask, args=args, instructions=len(executed), metadata_word_stores=len(writes), stopped_before_ROM=True))
        images.append(dict(image=name, sha256=pin, SystemInit=hex(entry), call_site=hex(ins[stop].address), setup_bytes=raw[ins[start].address-BIAS:ins[stop].address-BIAS].hex(), cases=cases))
    result = dict(images=images, SDK_symbol_map_sha256=hashlib.sha256(mapping).hexdigest(), globals_bytes=0x7000, heap_bytes=0x7400, cache_bytes=0, derived_globals_span=['0x207c00','0x20ec00'], derived_heap_span=['0x20ec00','0x216000'], span_basis='Qualified global origin plus original sizes and documented SDK layout; no live heap measurement.', ROM_body_executed=False, hardware_or_auth_work=False, full_boot_or_library_ABI_proved=False, flash_ready=False)
    (HERE / 'checks.json').write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps(dict(images=len(images), cases=4, globals_bytes=0x7000, heap_bytes=0x7400, cache_bytes=0, ROM_executed=False)))


if __name__ == '__main__':
    main()
