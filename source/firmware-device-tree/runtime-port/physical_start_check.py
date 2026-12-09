#!/usr/bin/env python3
"""Execute stock17 press/release/poll sequences offline; no firmware patch or device IO."""
from pathlib import Path
import hashlib
import json
import struct
import sys
from datetime import datetime, timezone

from unicorn import UC_HOOK_CODE
from unicorn.arm_const import (
    UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_SP,
    UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3,
    UC_ARM_REG_R4, UC_ARM_REG_R5, UC_ARM_REG_R6, UC_ARM_REG_R7,
    UC_ARM_REG_R8, UC_ARM_REG_R9, UC_ARM_REG_R10, UC_ARM_REG_R11,
)

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'platform-port'))
import check_stock_ports as stock

PIN = '2d0f480efde36a17bdd1896020fff2a4f2b3105da72077b1d0b9664a29aaf1c2'
REGS = [UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3]
SAVED = [UC_ARM_REG_R4, UC_ARM_REG_R5, UC_ARM_REG_R6, UC_ARM_REG_R7,
         UC_ARM_REG_R8, UC_ARM_REG_R9, UC_ARM_REG_R10, UC_ARM_REG_R11]
STATE = 0x208594
ENTRIES = {'press': 0x83b514, 'release': 0x83b470, 'poll': 0x83b49a}


def main():
    raw = stock.ORIGINAL.read_bytes()
    assert hashlib.sha256(raw).hexdigest() == PIN
    stock.validate(raw)
    ram, overlay, _ = stock.initialize(raw)
    # Both routines use the same literal-backed record; fields8/9/10 are down/type/count.
    assert struct.unpack_from('<I', raw, 0x83b6d8 - 0x825fb0)[0] + 8 == STATE
    cases = [
        ('accepted_press', [0, 0, 0], 1, 0, ['press'], [1, 1, 0], [], 1),
        ('first_gate_refusal', [0, 0, 6], 0, 0, ['press'], [0, 0, 6], [], 0),
        ('second_gate_refusal', [0, 0, 6], 1, 1, ['press'], [0, 0, 6], [], 0),
        ('first_hold', [0, 0, 0], 1, 0, ['press'] + ['poll'] * 7,
         [1, 1, 7], [(0x83b4dc, 0x12)], 8),
        ('second_hold', [0, 0, 0], 1, 0, ['press'] + ['poll'] * 19,
         [1, 1, 19], [(0x83b4dc, 0x12), (0x83b4dc, 0x13)], 20),
        ('release_without_poll_preserves_count', [1, 1, 6], 1, 0,
         ['release'], [0, 1, 6], [], 0),
        ('release_repress_before_poll', [1, 1, 6], 1, 0,
         ['release', 'press', 'poll'], [1, 1, 7], [(0x83b4dc, 0x12)], 2),
        ('release_poll_repress', [1, 1, 6], 1, 0,
         ['release', 'poll', 'press', 'poll'], [1, 1, 1], [], 2),
        ('counter_wrap', [1, 1, 255], 1, 0, ['poll'], [1, 1, 0], [], 1),
    ]
    results = []
    for name, initial, gate1, gate2, sequence, expected, expected_calls, expected_timers in cases:
        cpu = stock.setup(raw, ram, overlay)
        cpu.mem_write(STATE - 4, b'\x5a' * 12)
        cpu.mem_write(STATE, bytes(initial))
        before = bytes(cpu.mem_read(STATE - 4, 12))
        cpu.mem_write(0x202d00, b'\x5a' * 32)
        for i, register in enumerate(SAVED):
            cpu.reg_write(register, 0xa5000000 + i)
        calls, timers = [], []

        def hook(c, address, size, ignored):
            value = None
            if address == 0x83ae18:
                value = gate1
            elif address == 0x83ae62:
                value = gate2
            elif address == 0x83b478:
                value = 0
            elif address == 0x829c90:
                arguments = [c.reg_read(r) for r in REGS]
                assert arguments[1:] == [0x83b49b, 250, 0]
                timers.append(arguments)
                value = 1
            elif address in (0x838aca, 0x83b1a8):
                site = (c.reg_read(UC_ARM_REG_LR) & ~1) - 4
                calls.append((site, c.reg_read(UC_ARM_REG_R0)))
                value = 0
            elif address < 0x40000 and address != 0x1000:
                raise AssertionError('Unexpected ROM call ' + hex(address))
            if value is not None:
                c.reg_write(UC_ARM_REG_R0, value)
                c.reg_write(UC_ARM_REG_PC, c.reg_read(UC_ARM_REG_LR))

        cpu.hook_add(UC_HOOK_CODE, hook)
        steps = []
        for action in sequence:
            cpu.reg_write(UC_ARM_REG_LR, 0x1001)
            stock.call(cpu, ENTRIES[action])
            steps.append({'action': action, 'state': list(cpu.mem_read(STATE, 3))})
            assert cpu.reg_read(UC_ARM_REG_SP) == 0x203000
            assert [cpu.reg_read(r) for r in SAVED] == [0xa5000000 + i for i in range(8)]
        after = bytes(cpu.mem_read(STATE - 4, 12))
        assert list(after[4:7]) == expected, (name, after.hex())
        assert after[:4] == before[:4] and after[7:] == before[7:]
        assert calls == expected_calls and len(timers) == expected_timers, (name, calls, timers)
        assert bytes(cpu.mem_read(0x202d00, 32)) == b'\x5a' * 32
        results.append({'case': name, 'steps': steps, 'calls': calls,
                        'timer_requests': len(timers), 'passed': True})
    assert stock.ORIGINAL.read_bytes() == raw
    report = {
        'checked_at_utc': datetime.now(timezone.utc).isoformat(),
        'original_sha256': PIN,
        'script_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        'cases': len(results), 'results': results,
        'native_entries': {k: hex(v) for k, v in ENTRIES.items()},
        'substitutions': ['press eligibility queries83ae18/83ae62',
                          'screen query83b478', 'timer helper829c90 request accepted',
                          'stock single/hold downstream action'],
        'actual_native_executed': ['press eligibility branches and down/type stores',
                                   'release down-byte clear', 'poll counter/threshold/clear sequence'],
        'physical_start_timestamp_proven': False,
        'elapsed_hold_duration_proven': False,
        'actual_irq_delivery_or_timer_context_proven': False,
        'hardware_tested': False, 'production_object_changed': False,
        'firmware_image_created': False, 'flash_ready': False,
    }
    (HERE / 'physical-start-checks.json').write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps({'cases': len(results), 'passed': True, 'flash_ready': False}))


if __name__ == '__main__':
    main()
