#!/usr/bin/env python3
"""Trace only measured dispatcher bytes; stop before any unmeasured instruction."""
import hashlib
import json
from pathlib import Path
import struct

from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_MODE_MCLASS, UC_HOOK_CODE
from unicorn.arm_const import UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3, UC_ARM_REG_R4, UC_ARM_REG_SP, UC_ARM_REG_LR, UC_ARM_REG_PC

HERE = Path(__file__).resolve().parent
CAPTURES = HERE.parents[1]/'stock-code-probe'


def trace(pages, selector, arguments=None):
    cpu = Uc(UC_ARCH_ARM, UC_MODE_THUMB | UC_MODE_MCLASS)
    cpu.mem_map(0, 0x40000); cpu.mem_map(0x800000, 0x30000); cpu.mem_map(0x200000, 0x20000)
    for address, data in pages:
        cpu.mem_write(address, data)
    values = [0x202200+4*i for i in range(8)] if arguments is None else arguments + [0] * (8-len(arguments))
    cpu.mem_write(0x202000, struct.pack('<8I', *values))
    cpu.reg_write(UC_ARM_REG_SP, 0x203000); cpu.reg_write(UC_ARM_REG_LR, 0x1001)
    cpu.reg_write(UC_ARM_REG_R0, selector); cpu.reg_write(UC_ARM_REG_R1, 0x202000)
    steps, stop = [], []

    def hook(emu, address, size, ignored):
        if not any(start <= address and address+size <= start+len(data) for start, data in pages):
            stop.append({'address': hex(address), 'arguments': [emu.reg_read(r) for r in [UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3]],
                         'r4': hex(emu.reg_read(UC_ARM_REG_R4)),
                         'return': hex(emu.reg_read(UC_ARM_REG_LR))})
            emu.emu_stop(); return
        steps.append(address)

    cpu.hook_add(UC_HOOK_CODE, hook)
    cpu.emu_start(0x81b8a9, 0x1000, count=1000)
    assert len(stop) == 1, 'Unexpected measured dispatch exit/budget'
    return {'selector': hex(selector), 'measured_instructions': len(steps), 'stop_before_unmeasured': stop[0],
            'branch_path': [hex(a) for a in steps]}


def main():
    specs = [(0x81b8a8, 'active-dispatcher-0081b8a8-512.sample'), (0x81bc00, 'fourth-0081bc00.sample'),
             (0x81baa8, 'fifth-0081baa8.sample'), (0x80e768, 'fifth-0080e768.sample'),
             (0x81bd00, 'sixth-0081bd00.sample'), (0x81c100, 'sixth-0081c100.sample'),
             (0x81c000, 'sixth-0081c000.sample'), (0x81c260, 'seventh-0081c260.sample')]
    pages = [(address, (CAPTURES/name).read_bytes()) for address, name in specs]
    assert hashlib.sha256(pages[0][1]).hexdigest() == 'f2f5e373a174101baf98fad656bc957d10ea78b3d0f73314c11b2419d0479d17'
    assert len(pages[1][1]) == 256
    for index, expected in [(4, '370e6c2c3623ede304397674377d2c5b2f6f21bf0da7230a34623590bf75cc72'),
                            (5, '79455d941ca61a7144c8709ea293901a7c8e1fd078fa7a6dd8436bad0a7e6119'),
                            (6, '92104cacc22b0d20f6d3e3616e124906008a405f8586f9d7e2dabb0ef58ed983'),
                            (7, 'feb56dff0362f00493f6e3bde231f1dcf6ba9c98c666701e0fdc50ed7a293834')]:
        assert hashlib.sha256(pages[index][1]).hexdigest() == expected
    results = [trace(pages, selector) for selector in [0x102, 0x104, 0x3002, 0x3004, 0x3502, 0x3600, 0x3602, 0x3610, 0x370c]]
    argument_checks = []
    for selector, values, target, expected, output in [
        (0x3002, [0], 0x81eb88, [0], None),
        (0x3002, [1], 0x81eb88, [1], None),
        (0x3002, [255], 0x81eb88, [1], None),
        (0x3004, [0x202101], 0x820098, [0x202101], None),
        (0x3502, [3, 0x202300, 0x202306, 0x202320], 0x81ecd0, [3, 0x202300, 0x202306], 0x202320),
        (0x3602, [3, 0x202320], 0x81e0a4, [3], 0x202320),
        (0x3610, [3, 0x202304, 0x202320], 0x81d934, [3, 0x202304], 0x202320),
        (0x370c, [0x202100, 0x202308, 0x202324, 0x202330], 0x8200a4,
         [0x202100, 0x202308, 0x202324], 0x202330),
    ]:
        actual = trace(pages, selector, values)['stop_before_unmeasured']
        assert int(actual['address'],16) == target and actual['arguments'][:len(expected)] == expected
        assert output is None or int(actual['r4'],16) == output
        argument_checks.append({'selector': hex(selector), 'input': values, 'callee': hex(target), 'passed': True})
    report = {'pages': [{'address': hex(a), 'bytes': len(b), 'sha256': hashlib.sha256(b).hexdigest()} for a,b in pages],
              'results': results, 'argument_checks': argument_checks,
              'scope': 'Measured dispatcher branch selection and argument decoding only; arguments are synthetic, all unmeasured code is stopped before execution.',
              'actual_controller_actions': False, 'completion_verified': False, 'flash_ready': False}
    (HERE/'dispatch-routes.json').write_text(json.dumps(report, indent=2)+'\n')
    print(json.dumps(report, indent=2))


if __name__ == '__main__':
    main()
