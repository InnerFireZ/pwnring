#!/usr/bin/env python3
"""Byte-pinned direct application footprint; opaque callees are not executed."""
import hashlib
import json
from pathlib import Path
import struct

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[4]
ORIGINAL = ROOT/'firmware/original/R11C_1304/RT11C_1.00.17_251215.bin'
PIN = '2d0f480efde36a17bdd1896020fff2a4f2b3105da72077b1d0b9664a29aaf1c2'
BASE = 0x825fb0
FUNCTIONS = (
    (0x83ebd0, 58, 'f3cb47f144fb74e26009e5c54bc7d3d05acf6814317b74a5930b2c69d47a447d'),
    (0x83f8bc, 24, '02fea25a46ff3557e0e7097d3e4ef73737716382c2fd350947964d2328ea1300'),
)


def inspect(raw):
    assert hashlib.sha256(raw).hexdigest() == PIN
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    functions = []
    for start, size, pin in FUNCTIONS:
        body = raw[start-BASE:start-BASE+size]
        assert hashlib.sha256(body).hexdigest() == pin
        instructions = list(md.disasm(body, start))
        assert sum(i.size for i in instructions) == size
        literals = []
        memory = []
        calls = []
        for ins in instructions:
            word = int.from_bytes(ins.bytes, 'little')
            if len(ins.bytes) == 2 and word & 0xf800 == 0x4800:
                address = ((ins.address+4) & ~3) + (word & 255)*4
                value = struct.unpack_from('<I', raw, address-BASE)[0]
                literals.append(dict(site=hex(ins.address), address=hex(address), value=hex(value)))
            elif '[' in ins.op_str:
                memory.append((hex(ins.address), ins.mnemonic, ins.op_str))
            if ins.mnemonic == 'bl':
                calls.append(dict(site=hex(ins.address), target=ins.op_str))
        functions.append(dict(entry=hex(start), size=size, sha256=pin,
                              bytes_hex=body.hex(), literals=literals,
                              nonliteral_memory=memory, calls=calls,
                              instructions=[f'{i.address:08x}: {i.mnemonic} {i.op_str}' for i in instructions]))
    assert functions[0]['nonliteral_memory'] == [
        ('0x83ebdc', 'ldrb', 'r0, [r2, #1]'),
        ('0x83ebe4', 'ldrb', 'r1, [r2, #5]')]
    assert functions[1]['nonliteral_memory'] == [
        ('0x83f8c0', 'ldrb', 'r1, [r1, #6]'),
        ('0x83f8cc', 'ldrh', 'r2, [r1, #8]'),
        ('0x83f8d0', 'strh', 'r0, [r1, #8]')]
    assert [x['value'] for x in functions[0]['literals']] == [
        '0x208598', '0x40040000', '0x33333333', '0x40073333']
    assert [x['value'] for x in functions[1]['literals']] == ['0x208598', '0x20dbdc']
    assert [x['target'] for x in functions[0]['calls']] == [
        '#0x83df6e', '#0x83df84', '#0x83de78', '#0x83df6e']
    assert [x['target'] for x in functions[1]['calls']] == ['#0x83ebd0']
    constants = [struct.unpack('<d', struct.pack('<II', low, high))[0]
                 for low, high in [(0, 0x40040000), (0x33333333, 0x40073333)]]
    assert constants == [2.5, 2.9]
    return functions, constants


def main():
    raw = ORIGINAL.read_bytes()
    functions, constants = inspect(raw)
    bad = bytearray(raw)
    bad[0x83ebd0-BASE] ^= 1
    try:
        inspect(bad)
    except AssertionError:
        pass
    else:
        raise AssertionError('changed original accepted')
    report = dict(source=str(ORIGINAL), source_sha256=PIN, image_base=hex(BASE),
                  functions=functions, ieee754_literal_interpretations=constants,
                  direct_global_reads=['0x208599:u8', '0x20859d:u8',
                                       '0x20859e:u8', '0x20dbe4:u16'],
                  direct_global_writes=['0x20dbe4:u16'],
                  direct_changed_coefficient_reads=False,
                  coefficient_bytes_excluded=['0x20dbe1', '0x20dbe2'],
                  caller_return='inputR0 unchanged if profile+6<=4; otherwise full32-bit oldAccumulator+helperResult, with low16 stored',
                  opaque_application_callees=['0x83df6e', '0x83df84', '0x83de78'],
                  transitive_global_effects_proved=False,
                  source_functions_reviewed=2, changed_original_refusals=1,
                  rom_bodies_read_or_executed=False, native_execution=False,
                  device_actions=0, canonical_changes=False,
                  retirement_approved=False, flash_ready=False,
                  checker_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest())
    (HERE/'reader-checks.json').write_text(json.dumps(report, indent=2)+'\n')
    print('PASS: two direct-footprint bodies/literals/calls pinned; coefficients not directly read; helper effects unproved')


if __name__ == '__main__':
    main()
