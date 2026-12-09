#!/usr/bin/env python3
"""Exercise captured selector-104 argument normalization, without controller code."""
import hashlib
import json
from pathlib import Path
import struct

from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_MODE_MCLASS, UC_HOOK_CODE
from unicorn.arm_const import (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2,
                               UC_ARM_REG_R3, UC_ARM_REG_SP, UC_ARM_REG_LR,
                               UC_ARM_REG_PC)

HERE = Path(__file__).resolve().parent
SOURCE = HERE.parents[1] / 'stock-code-probe/fifth-00816350.sample'


def main():
    measured = SOURCE.read_bytes()
    assert len(measured) == 256
    assert struct.unpack_from('<II', measured, 0x30) == (0x207724, 0x20744e)
    checks = []
    for pairable, oob in [(0, 0), (1, 1), (255, 2)]:
        for accepted in [0, 1, 255]:
            cpu = Uc(UC_ARCH_ARM, UC_MODE_THUMB | UC_MODE_MCLASS)
            cpu.mem_map(0x810000, 0x10000)
            cpu.mem_map(0x200000, 0x10000)
            cpu.mem_write(0x816350, measured)
            cpu.mem_write(0x207724, bytes([oob]))
            cpu.mem_write(0x20744e, struct.pack('<BBH', pairable, 3, 1))
            cpu.reg_write(UC_ARM_REG_SP, 0x203000)
            cpu.reg_write(UC_ARM_REG_LR, 0x1001)
            observed = []

            def hook(emu, address, size, unused):
                if address == 0x1000:
                    emu.emu_stop(); return
                if address == 0x8139ae:
                    args = [emu.reg_read(r) for r in
                            [UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3]]
                    assert args == [int(bool(pairable)), 1, 3, int(bool(oob))]
                    observed.append(args)
                    emu.reg_write(UC_ARM_REG_R0, accepted)
                    emu.reg_write(UC_ARM_REG_PC, emu.reg_read(UC_ARM_REG_LR))
                elif not 0x816350 <= address < 0x816380:
                    raise AssertionError(f'Unmeasured instruction: {address:#x}')

            cpu.hook_add(UC_HOOK_CODE, hook)
            cpu.emu_start(0x816351, 0x1000, count=1000)
            result = cpu.reg_read(UC_ARM_REG_R0)
            assert len(observed) == 1 and result == (0 if accepted else 7)
            checks.append({'pairable_byte': pairable, 'oob_byte': oob,
                           'mock_internal_result': accepted, 'observed_arguments': observed[0],
                           'status': result, 'passed': True})
    report = {'source': str(SOURCE), 'source_sha256': hashlib.sha256(measured).hexdigest(),
              'entry': '0x816350', 'substituted_callee': '0x8139ae',
              'stock_owned_config_addresses': ['0x207724', '0x20744e'],
              'checks': checks, 'passed': True,
              'limits': 'The internal controller function is never executed. A zero API status proves only modeled request acceptance, not radio transition or completion.',
              'controller_calls': False, 'flash_ready': False}
    (HERE / 'pairable-implementation-checks.json').write_text(json.dumps(report, indent=2) + '\n')
    print(f'{len(checks)} captured selector-104 forwarding cases passed; no controller execution')


if __name__ == '__main__':
    main()
