#!/usr/bin/env python3
"""Pinned application-only extraction; never reads/executes a ROM body."""
import hashlib
import json
from pathlib import Path
import struct

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]
BASE = 0x825fb0
SOURCES = (
    ('RT11C_1.00.12_250610.bin',
     'cb9cc77ff9db034d36f302bb6b85617d36970455e6e7a7b3200917d4520e968a',
     0x8296a6, 0x8296c6, 0x208988, 164, 0x826934),
    ('RT11C_1.00.17_251215.bin',
     '2d0f480efde36a17bdd1896020fff2a4f2b3105da72077b1d0b9664a29aaf1c2',
     0x8296ee, 0x82970e, 0x2089a4, 100, 0x826938),
)
MD = Cs(CS_ARCH_ARM, CS_MODE_THUMB)


def disassemble(raw, start, end):
    body = raw[start-BASE:end-BASE]
    ins = list(MD.disasm(body, start))
    assert sum(i.size for i in ins) == len(body)
    return body, ins


def literal(raw, ins):
    word = int.from_bytes(ins.bytes, 'little')
    assert len(ins.bytes) == 2 and word & 0xf800 == 0x4800
    address = ((ins.address+4) & ~3) + (word & 255)*4
    return address, struct.unpack_from('<I', raw, address-BASE)[0]


def extract(raw, name, pin, loader, saver, buffer, size, init_end):
    assert hashlib.sha256(raw).hexdigest() == pin
    body, ins = disassemble(raw, loader, loader+32)
    expected = [
        ('push', '{r4, lr}'), ('movs', 'r1, #1'),
        ('movs', f'r2, #{hex(size)}'), ('lsls', 'r1, r1, #9'),
        ('ldr', None), ('bl', '#0x7b1e'), ('ldr', None), ('ldr', None),
        ('ldr', 'r0, [r0]'), ('cmp', 'r0, r1'),
        ('beq', f'#{hex(loader+28)}'), ('movs', 'r0, #0'),
        ('pop', '{r4, pc}'), ('movs', 'r0, #1'), ('pop', '{r4, pc}'),
    ]
    assert len(ins) == len(expected)
    for i, (mnemonic, operand) in zip(ins, expected):
        assert i.mnemonic == mnemonic and (operand is None or i.op_str == operand)
    assert literal(raw, ins[4])[1] == buffer
    assert literal(raw, ins[6])[1] == buffer
    assert literal(raw, ins[7])[1] == 0xa1b2c3e5
    loader_record = record(loader, body, ins)

    body, ins = disassemble(raw, 0x826904, init_end)
    expected_prefix = [
        ('push', '{r4, lr}'), ('bl', f'#{hex(loader)}'), ('ldr', None),
        ('cmp', 'r0, #0'), ('bne', '#0x826920'),
        ('movs', f'r1, #{hex(size)}'), ('mov', 'r0, r4'),
        ('bl', '#0x3f918'), ('ldr', None), ('str', 'r0, [r4]'),
        ('bl', f'#{hex(saver)}'),
    ]
    for i, (mnemonic, operand) in zip(ins, expected_prefix):
        assert i.mnemonic == mnemonic and (operand is None or i.op_str == operand)
    assert ins[11].address == 0x826920
    assert literal(raw, ins[2])[1] == buffer
    assert literal(raw, ins[8])[1] == 0xa1b2c3e5
    assert ins[-1].mnemonic == 'pop' and ins[-1].op_str == '{r4, pc}'
    init_record = record(0x826904, body, ins)
    return dict(source=name, sha256=pin, requested_size=size,
                buffer=hex(buffer), logical_offset='0x200',
                loader=loader_record, startup_default=init_record,
                loader_literals=[dict(address=hex(a), value=hex(v))
                    for a, v in (literal(raw, i) for i in [
                        list(MD.disasm(raw[loader-BASE:loader-BASE+32], loader))[j]
                        for j in (4, 6, 7)])])


def record(start, body, ins):
    return dict(entry=hex(start), size=len(body), bytes_hex=body.hex(),
                sha256=hashlib.sha256(body).hexdigest(),
                instructions=[f'{i.address:08x}: {i.mnemonic} {i.op_str}' for i in ins])


def main():
    observations = []
    pin_rejections = 0
    for spec in SOURCES:
        raw = (ROOT/'firmware/original/R11C_1304'/spec[0]).read_bytes()
        observations.append(extract(raw, *spec))
        changed = bytearray(raw)
        changed[spec[2]-BASE] ^= 1
        try:
            extract(changed, *spec)
        except AssertionError:
            pin_rejections += 1
        else:
            raise AssertionError('changed source accepted')
    assert pin_rejections == 2
    sdk = Path('/tmp/orbit-r11c-sdk-reference/vendor/realtek/BEE3_SDK_V1.4.1/sdk')
    sdk_inputs = []
    for relative, pin, fragments in (
        ('inc/platform/ftl.h', 'effcb21fd7efe701163dc249a519b566d1da98d754020179298601d473cdc389',
         ['uint32_t ftl_save(void *pdata, uint16_t offset, uint16_t size);',
          'uint32_t ftl_load(void *pdata, uint16_t offset, uint16_t size);']),
        ('board/evb/ble_peripheral/gcc/build/app.map',
         '43d945f520985e00750d4bbbeb645975658941fbc2b47c829b4bb71875e38982',
         ['ftl_load = 0x7b1f', 'ftl_save = 0x7b33', '__aeabi_memclr4 = 0x3f919']),
    ):
        data = (sdk/relative).read_bytes()
        assert hashlib.sha256(data).hexdigest() == pin
        assert all(fragment in data.decode() for fragment in fragments)
        sdk_inputs.append(dict(path=str(sdk/relative), sha256=pin, fragments=fragments))
    receipt = dict(observations=observations, sdk_mapping_only=sdk_inputs,
                   application_functions_examined=4, changed_source_rejections=pin_rejections,
                   rom_bodies_read_or_executed=False, device_actions=0,
                   compatibility_proved=False, flash_ready=False,
                   checker_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest())
    (HERE/'checks.json').write_text(json.dumps(receipt, indent=2)+'\n')
    print('PASS: four pinned application load/default functions; two changed-source refusals; SDK mapping only')


if __name__ == '__main__':
    main()
