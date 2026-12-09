#!/usr/bin/env python3
"""Execute the real gesture selector with retained entries and poisoned interiors."""
from pathlib import Path
import hashlib
import json
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_MODE_MCLASS, UC_HOOK_CODE
from unicorn.arm_const import (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2,
    UC_ARM_REG_R3, UC_ARM_REG_R4, UC_ARM_REG_R5, UC_ARM_REG_R6,
    UC_ARM_REG_R7, UC_ARM_REG_SP, UC_ARM_REG_LR, UC_ARM_REG_PC)

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
BASE = 0x825fb0
SOURCE = ROOT / 'firmware/original/R11C_1304/RT11C_1.00.17_251215.bin'
PIN = '2d0f480efde36a17bdd1896020fff2a4f2b3105da72077b1d0b9664a29aaf1c2'
RANGES = ((0x83864a, 0x8386be), (0x8386c0, 0x838754), (0x845454, 0x845680))
EXTERNAL = {0x8336d0, 0x82769a, 0x829c90, 0x829d9a, 0x829dc4,
            0x829ea4, 0x8347b6, 0x82c7c2, 0x82c8c2}

def execute(raw, selector, protocol, disabled, entry=0x838754):
    cpu = Uc(UC_ARCH_ARM, UC_MODE_THUMB | UC_MODE_MCLASS)
    cpu.mem_map(0x820000, 0x30000)
    cpu.mem_write(BASE, raw)
    cpu.mem_map(0x200000, 0x10000)
    cpu.mem_map(0x1000, 0x1000)
    cpu.mem_write(0x1000, b'\x00\xbe')
    if disabled:
        for start, end in RANGES:
            cpu.mem_write(start, b'\xbe' * (end-start))
        for address, expected in ((0x838648, b'\x70\xb5'), (0x8386be, b'\x10\xb5')):
            assert bytes(cpu.mem_read(address, 2)) == expected
            cpu.mem_write(address, b'\x70\x47')
    registers = (UC_ARM_REG_R4, UC_ARM_REG_R5, UC_ARM_REG_R6, UC_ARM_REG_R7)
    for i, reg in enumerate(registers):
        cpu.reg_write(reg, 0x12340000+i)
    for i, reg in enumerate((UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3)):
        cpu.reg_write(reg, 0x500+i)
    cpu.reg_write(UC_ARM_REG_SP, 0x203000)
    cpu.reg_write(UC_ARM_REG_LR, 0x1001)
    calls = []
    visits = []
    def hook(c, address, length, unused):
        if address == 0x1000:
            c.emu_stop()
            return
        if disabled:
            assert not any(start <= address < end for start, end in RANGES), hex(address)
        if address in (0x838648, 0x8386be):
            visits.append(hex(address))
        if address in EXTERNAL:
            calls.append([address] + [c.reg_read(r) for r in
                (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3)])
            result = selector if address == 0x8336d0 else protocol if address == 0x82769a else 1
            c.reg_write(UC_ARM_REG_R0, result)
            c.reg_write(UC_ARM_REG_PC, c.reg_read(UC_ARM_REG_LR))
        else:
            assert (0x838648 <= address < 0x8387ca or 0x83e8fc <= address < 0x83e916), hex(address)
    cpu.hook_add(UC_HOOK_CODE, hook)
    cpu.emu_start(entry | 1, 0, count=1500)
    assert cpu.reg_read(UC_ARM_REG_PC) == 0x1000
    assert cpu.reg_read(UC_ARM_REG_SP) == 0x203000
    assert [cpu.reg_read(r) for r in registers] == [0x12340000+i for i in range(4)]
    return calls, visits, bytes(cpu.mem_read(0x20d814, 0x19))

def main():
    raw = SOURCE.read_bytes()
    assert hashlib.sha256(raw).hexdigest() == PIN
    results = []
    for protocol in (1, 2):
        for selector in (*range(13), 255):
            original, original_visits, _ = execute(raw, selector, protocol, False)
            disabled, disabled_visits, state = execute(raw, selector, protocol, True)
            timers = [call for call in original if call[0] == 0x829c90]
            if selector in (2, 4):
                assert len(timers) == 1 and original_visits == ['0x8386be']
                assert disabled == [call for call in original if call[0] != 0x829c90]
                assert disabled_visits == ['0x8386be']
            else:
                assert not timers and not original_visits and not disabled_visits
                assert original == disabled
            assert state == bytes(len(state))
            results.append(dict(selector=selector, protocol=protocol,
                native_trajectory_scheduling_removed=bool(timers),
                other_native_calls_preserved=True, callee_saved_and_stack_preserved=True))
    for entry in (0x838648, 0x8386be):
        calls, visits, state = execute(raw, 0, 1, True, entry)
        assert not calls and visits == [hex(entry)] and state == bytes(len(state))
    report = dict(stock_sha256=PIN, checker_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        native_dispatch_cases=results, retained_entry_cases=2,
        reclaimed_interiors_poisoned=True, actual_switch_helper_executed=True,
        substitutions=['native selector getter and report-format getter return controlled valid selections',
                       'external actions/timer creation recorded without peripheral side effects',
                       'isolated cold-zero RAM'],
        proves='Observed native selector paths preserve unrelated calls and never enter reclaimed interiors after disabling trajectory entries',
        does_not_prove=['all computed firmware ingress', 'physical behavior', 'final full-image integration'],
        production_modified=False, hardware_tested=False, flash_ready=False)
    (HERE / 'disabled-dispatch-checks.json').write_text(json.dumps(report, indent=2)+'\n')
    print(f'PASS: {len(results)} actual native selector comparisons +2 retained entries; poisoned interiors untouched')

if __name__ == '__main__':
    main()
