#!/usr/bin/env python3
"""Execute exact stock Thumb ports with explicit ROM/peripheral substitutions. No device IO."""
import hashlib
import json
from pathlib import Path
import struct
import sys

from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_MODE_MCLASS, UC_HOOK_CODE
from unicorn.arm_const import UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3, UC_ARM_REG_PC, UC_ARM_REG_LR, UC_ARM_REG_SP

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE.parent))
from prepare import initialize, validate

ORIGINAL = ROOT/'firmware/original/R11C_1304/RT11C_1.00.17_251215.bin'
REGS = [UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3]


def setup(raw, ram, overlay):
    cpu = Uc(UC_ARCH_ARM, UC_MODE_THUMB | UC_MODE_MCLASS)
    cpu.mem_map(0, 0x40000)
    cpu.mem_map(0x820000, 0x30000)
    cpu.mem_map(0x200000, 0x20000)
    cpu.mem_write(0x200000, b'\xa5'*0x20000)
    cpu.mem_write(0x826400, raw[0x450:])
    cpu.mem_write(0x207c00, ram)
    cpu.mem_write(0x20df68, overlay)
    cpu.reg_write(UC_ARM_REG_SP, 0x203000)
    cpu.reg_write(UC_ARM_REG_LR, 0x1001)
    return cpu


def call(cpu, address, *arguments):
    for register, value in zip(REGS, arguments):
        cpu.reg_write(register, value)
    cpu.emu_start(address | 1, 0x1000, count=10000)
    assert cpu.reg_read(UC_ARM_REG_PC) == 0x1000, 'Stock function exceeded instruction budget'


def returned(cpu):
    cpu.reg_write(UC_ARM_REG_PC, cpu.reg_read(UC_ARM_REG_LR))


def display_checks(raw, ram, overlay):
    results = []
    for rotated in [0, 1]:
        for running in [0, 1]:
            for color in [0, 1, 2]:
                cpu = setup(raw, ram, overlay)
                frame = bytearray([3, color, 0, 6, 0x4f, 0x4f, 7, 0x32, 3, 21, 0, 0, 0, 0, 0, 0])
                if not running:
                    frame[2:7] = bytes(5)
                cpu.mem_write(0x202000, bytes(frame))
                cpu.mem_write(0x20dbc5, bytes([rotated]))
                before = bytes(cpu.mem_read(0x201ffc, 24))
                wire, mode = [], []

                def hook(emu, address, size, ignored):
                    a, b, c = [emu.reg_read(r) for r in REGS[:3]]
                    if address == 0x1000:
                        emu.emu_stop()
                    elif address == 0x3f918:
                        assert b == 20 and 0x202f00 <= a < 0x203000
                        emu.mem_write(a, bytes(b)); returned(emu)
                    elif address == 0x3f848:
                        assert b == 0x202000 and c == 16
                        emu.mem_write(a, bytes(emu.mem_read(b, c))); returned(emu)
                    elif address == 0x83b6c2:
                        mode.append(a); returned(emu)
                    elif address == 0x83b39c:
                        assert a == 0x40012000 and c == 18
                        wire.append(bytes(emu.mem_read(b, c))); returned(emu)
                    elif address < 0x40000:
                        raise AssertionError('Unmodeled ROM call: '+hex(address))

                cpu.hook_add(UC_HOOK_CODE, hook)
                call(cpu, 0x83af72, 0x202000, 16)
                expected = bytearray(b'\x55\xaa'+frame)
                if rotated:
                    expected[4:9] = bytes(((v & 7) << 3) | ((v & 0x38) >> 3) | (v & 0x40) for v in reversed(frame[2:7]))
                assert wire == [bytes(expected)] and mode == [0x32]
                assert bytes(cpu.mem_read(0x201ffc, 24)) == before
                results.append({'rotated': rotated, 'running': running, 'color': color, 'wire': wire[0].hex(), 'passed': True})
    return results


def io_checks(raw, ram, overlay):
    results = []
    for kind, target in [(0, 0x82ced8), (14, 0x82d1f6), (17, None), (25, 0x129ee), (0x7ffe, None)]:
        cpu = setup(raw, ram, overlay)
        message = struct.pack('<HHI', kind, 2, 0x06050403)
        calls = []

        def hook(emu, address, size, ignored):
            if address == 0x1000:
                emu.emu_stop()
            elif address in [0x82ced8, 0x82d1f6, 0x129ee]:
                arg = emu.reg_read(UC_ARM_REG_R0)
                if address != 0x129ee:
                    assert bytes(emu.mem_read(arg, 8)) == message
                calls.append(address); returned(emu)
            elif address < 0x40000:
                raise AssertionError('Unmodeled ROM call: '+hex(address))

        cpu.hook_add(UC_HOOK_CODE, hook)
        call(cpu, 0x82cfd6, *struct.unpack('<II', message))
        assert calls == ([] if target is None else [target])
        results.append({'type': kind, 'route': None if target is None else hex(target), 'message_preserved': target in [0x82ced8, 0x82d1f6], 'passed': True})
    return results


def gap_checks(raw, ram, overlay):
    results = []
    targets = {0x82cdc0, 0x82cc4e, 0x82cbea, 0x82cb66, 0x82cab2, 0x83c6a8, 0x83c660, 0x83c6be, 0x83c676, 0x83c414}
    for subtype in range(13):
        cpu = setup(raw, ram, overlay)
        message = struct.pack('<HHI', 0, subtype, 0x06050403)
        cpu.mem_write(0x202000, message)
        calls = []

        def hook(emu, address, size, ignored):
            if address == 0x1000:
                emu.emu_stop()
            elif address == 0x5aa8:
                returned(emu)
            elif address in targets:
                calls.append({'target': hex(address), 'arguments': [emu.reg_read(r) for r in REGS[:3]]})
                returned(emu)
            elif address < 0x40000:
                raise AssertionError('Unmodeled ROM call: '+hex(address))

        cpu.hook_add(UC_HOOK_CODE, hook)
        call(cpu, 0x82ced8, 0x202000)
        assert bytes(cpu.mem_read(0x202000, 8)) == message
        results.append({'subtype': subtype, 'calls': calls, 'passed': True})
    return results


def button_checks(raw, ram, overlay):
    results = []
    cases = [
        ('short_next', 0, 1, 0, 0, 0x83b4f8, 0x11),
        ('short_wake', 0, 1, 0, 1, 0x83b4f8, 0xf),
        ('hold_first', 1, 1, 6, 0, 0x83b4dc, 0x12),
        ('hold_later', 1, 1, 18, 0, 0x83b4dc, 0x13),
        ('hold_between', 1, 1, 7, 0, None, None),
        ('release_other', 0, 5, 0, 0, 0x83b506, 0x11),
        ('release_after_hold', 0, 1, 6, 0, None, None),
    ]
    for name, down, subtype, count, screen_active, expected_site, expected_cause in cases:
        cpu = setup(raw, ram, overlay)
        cpu.mem_write(0x208594, bytes([down, subtype, count]))
        sites, timers = [], []

        def hook(emu, address, size, ignored):
            if address == 0x1000:
                emu.emu_stop()
            elif address == 0x83b478:
                emu.reg_write(UC_ARM_REG_R0, screen_active); returned(emu)
            elif address == 0x829c90:
                args = [emu.reg_read(r) for r in REGS]
                assert args[1] == 0x83b49b and args[2:] == [250, 0]
                timers.append(args); returned(emu)
            elif address in [0x83b1a8, 0x838aca]:
                sites.append({'site': hex((emu.reg_read(UC_ARM_REG_LR) & ~1)-4), 'target': hex(address), 'arguments': [emu.reg_read(r) for r in REGS[:3]]})
                returned(emu)
            elif address < 0x40000:
                raise AssertionError('Unmodeled ROM call: '+hex(address))

        cpu.hook_add(UC_HOOK_CODE, hook)
        call(cpu, 0x83b49a)
        assert len(sites) == (0 if expected_site is None else 1)
        if sites:
            assert sites[0]['site'] == hex(expected_site) and sites[0]['arguments'][0] == expected_cause
        assert len(timers) == down
        if not down:
            assert bytes(cpu.mem_read(0x208594, 3)) == bytes(3)
        results.append({'case': name, 'calls': sites, 'timer_calls': timers, 'passed': True})
    return results


def confirmation_checks(raw, ram, overlay):
    results = []
    for entry, selector in [(0x83c6a8, 0x3606), (0x83c6be, 0x3607)]:
        for cause in [1, 2]:
            cpu = setup(raw, ram, overlay)
            seen = []

            def hook(emu, address, size, ignored):
                if address == 0x1000:
                    emu.emu_stop()
                elif address == 0x4926:
                    api, conn, decision, result = [emu.reg_read(r) for r in REGS]
                    assert api == selector and conn == 3 and decision == cause
                    emu.mem_write(result, b'\x07'); seen.append(api); returned(emu)
                elif address < 0x40000:
                    raise AssertionError('Unmodeled ROM call: '+hex(address))

            cpu.hook_add(UC_HOOK_CODE, hook)
            call(cpu, entry, 3, cause)
            assert seen == [selector] and cpu.reg_read(UC_ARM_REG_R0) == 7
            results.append({'entry': hex(entry), 'selector': hex(selector), 'cause': cause, 'status_propagated': True, 'passed': True})
    return results


def main():
    raw = ORIGINAL.read_bytes(); validate(raw)
    ram, overlay, _ = initialize(raw)
    report = {'original_sha256': hashlib.sha256(raw).hexdigest(), 'display': display_checks(raw, ram, overlay),
              'io': io_checks(raw, ram, overlay), 'gap': gap_checks(raw, ram, overlay), 'physical_button': button_checks(raw, ram, overlay),
              'confirmation_wrappers': confirmation_checks(raw, ram, overlay),
              'limits': 'Actual stock wrappers/switch/glyph transform execute. ROM copies/clear/logging and peripheral/action callees are substituted. No radio, silicon rendering, GAP completion, full boot or recovery test.',
              'firmware_image_created': False, 'hardware_tested': False, 'flash_ready': False}
    (HERE/'stock-port-checks.json').write_text(json.dumps(report, indent=2)+'\n')
    print(json.dumps(report, indent=2))


if __name__ == '__main__':
    main()
