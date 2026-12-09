#!/usr/bin/env python3
"""Verify shipped R11C wrapper ABI with a substituted SystemCall_Stack. No radio."""
import hashlib
import json
from pathlib import Path
import struct
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from check_stock_ports import ORIGINAL, setup, call, returned, initialize, validate, REGS
from unicorn import UC_HOOK_CODE
from unicorn.arm_const import UC_ARM_REG_PC, UC_ARM_REG_R0, UC_ARM_REG_SP

HERE = Path(__file__).resolve().parent


def stock_direct_state_callback(raw, ram, overlay):
    cpu = setup(raw, ram, overlay)
    log_calls = []

    def hook(emu, address, size, ignored):
        if address == 0x1000:
            emu.emu_stop(); return
        if address == 0x5aa8:
            log_calls.append([emu.reg_read(r) for r in REGS])
            returned(emu); return
        if address < 0x40000:
            raise AssertionError('Unmodeled ROM call: '+hex(address))
        assert not 0x82ced8 <= address < 0x82cfd6, 'Unexpected stock GAP dispatch'

    cpu.hook_add(UC_HOOK_CODE, hook)
    # An intentionally unmapped callback-data pointer establishes that the B0
    # default branch neither dereferences nor dispatches the GAP state message.
    call(cpu, 0x82d002, 0xb0, 0x60000000)
    assert cpu.reg_read(UC_ARM_REG_R0) == 0 and len(log_calls) == 1
    assert log_calls[0][3] == 0xb0
    return {'entry': '0x82d002', 'callback_type': '0xb0', 'passed': True,
            'observed': 'Logs unknown callback type and returns 0; no message dereference or stock GAP dispatch.',
            'integration_requirement': 'A replacement callback must explicitly copy/forward B0 state messages and preserve existing callback behavior for other types. Calling the old callback alone cannot preserve state delivery after switching to direct mode.',
            'limits': 'Logger substituted; does not prove the controller implements or serializes direct callback delivery.'}


def stock_link_configuration(raw, ram, overlay):
    cpu = setup(raw, ram, overlay)
    observed = []

    def hook(emu, address, size, ignored):
        if address == 0x8269a4:
            emu.emu_stop(); return
        if address != 0x4926:
            if address < 0x40000:
                raise AssertionError('Unmodeled ROM call: '+hex(address))
            return
        selector, count, output, _ = [emu.reg_read(r) for r in REGS]
        assert selector == 0x3001 and count == 1
        observed.append({'selector': hex(selector), 'configured_links': count})
        emu.mem_write(output, b'\x01')
        returned(emu)

    cpu.hook_add(UC_HOOK_CODE, hook)
    cpu.emu_start(0x82699f, 0x8269a4, count=1000)
    assert cpu.reg_read(UC_ARM_REG_PC) == 0x8269a4 and len(observed) == 1
    return {'caller': '0x82699e movs r0,#1; 0x8269a0 bl 0x83bede',
            'executed': observed, 'passed': True,
            'limits': 'Configured link count only. The controller initialization result is modeled; hardware maximum is not inferred.'}


def stock_pairing_configuration(raw, ram, overlay):
    cpu = setup(raw, ram, overlay)
    observed = []

    def hook(emu, address, size, ignored):
        if address == 0x83ef9c:
            emu.emu_stop(); return
        if address == 0x1000:
            emu.emu_stop(); return
        if address != 0x4926:
            if address < 0x40000:
                raise AssertionError('Unmodeled ROM call: '+hex(address))
            return
        api, parameter, count, value = [emu.reg_read(r) for r in REGS]
        if api in [0x102, 0x3600]:
            status = struct.unpack('<I', bytes(emu.mem_read(emu.reg_read(UC_ARM_REG_SP), 4)))[0]
            observed.append({'selector': hex(api), 'parameter': hex(parameter), 'size': count,
                             'value': bytes(emu.mem_read(value, count)).hex()})
            emu.mem_write(status, b'\0')
        else:
            assert api == 0x3004 and parameter == 0x82d003
            assert struct.unpack('<I', bytes(emu.mem_read(0x20de14, 4)))[0] == 0x82d003
        returned(emu)

    cpu.hook_add(UC_HOOK_CODE, hook)
    cpu.emu_start(0x82d631, 0x83ef9c, count=1000)
    assert cpu.reg_read(UC_ARM_REG_PC) == 0x83ef9c
    # Skip the hardware/identity/advertising operations. Keep the actual initializer's local frame.
    cpu.emu_start(0x82d743, 0x1000, count=10000)
    assert cpu.reg_read(UC_ARM_REG_PC) == 0x1000
    expected = [(0x102, 0x202, 1, '01'), (0x102, 0x203, 2, '0100'), (0x102, 0x204, 1, '03'),
                (0x3600, 0x211, 4, '00000000'), (0x3600, 0x212, 1, '00'),
                (0x3600, 0x213, 1, '00'), (0x3600, 0x214, 2, '0100')]
    assert [(int(x['selector'],16),int(x['parameter'],16),x['size'],x['value']) for x in observed] == expected
    return {'initializer': '0x82d630', 'executed_segments': ['0x82d630..0x82d666 locals', '0x82d742..0x82d7a6 setters/callback registration'],
            'setters': observed, 'stock_le_callback': '0x82d003', 'stock_le_callback_slot': '0x20de14', 'passed': True,
            'limits': 'Hardware/identity/advertising middle skipped; SystemCall_Stack returns modeled success. This proves stock values/widths and callback ownership, not controller completion.'}


def main():
    raw = ORIGINAL.read_bytes(); validate(raw)
    ram, overlay, _ = initialize(raw)
    fixtures = [
        ('gap_flags', 0x83be36, 0x102, 'set', [0x203, 2, 0x202010]),
        ('gap_io', 0x83be36, 0x102, 'set', [0x204, 1, 0x202012]),
        ('bond_auto', 0x83c61c, 0x3600, 'set', [0x213, 1, 0x202013]),
        ('apply_pairable', 0x83be68, 0x104, 'apply', []),
        ('authenticate', 0x83c64c, 0x3602, 'authenticate', [3]),
        ('configured_one_link', 0x83bede, 0x3001, 'init', [1]),
        ('stored_key_level', 0x83c74c, 0x3610, 'level', [3, 0x202020]),
        ('raw_peer_address', 0x83c44a, 0x3502, 'address', [3, 0x202020, 0x202026]),
        ('resolve_rpa', 0x83c866, 0x370c, 'resolve', [0x202030, 0x202020, 0x202026]),
        ('reply_display', 0x83c6be, 0x3607, 'reply', [3, 2]),
        ('reply_input', 0x83c676, 0x3604, 'input', [3, 0, 2]),
        ('reply_oob', 0x83c692, 0x3605, 'reply', [3, 2]),
        ('reply_numeric', 0x83c6d4, 0x3608, 'reply', [3, 2]),
        ('reply_just_works', 0x83c6a8, 0x3606, 'reply', [3, 1]),
        ('stack_queue_registration', 0x83be08, 0x100, 'set', [0x11111111, 0x22222222, 32]),
        ('direct_state_delivery', 0x83bef0, 0x3002, 'void', [0]),
        ('le_callback_registration', 0x83bf10, 0x3004, 'void', [0x202101]),
    ]
    results = []
    for name, entry, selector, shape, arguments in fixtures:
        for status in ([0, 1] if shape in ['address', 'resolve', 'init'] or selector == 0x100 else [0, 7]):
            cpu = setup(raw, ram, overlay)
            cpu.mem_write(0x202010, b'\x09\x00\x03\x00')
            cpu.mem_write(0x202030, b'\x01\x02\x03\x04\x05\x40')
            calls = []

            def hook(emu, address, size, ignored):
                if address == 0x1000:
                    emu.emu_stop(); return
                if address != 0x4926:
                    if address < 0x40000:
                        raise AssertionError('Unmodeled ROM call: '+hex(address))
                    return
                api, a, b, c = [emu.reg_read(r) for r in REGS]
                assert api == selector
                fifth = struct.unpack('<I', bytes(emu.mem_read(emu.reg_read(UC_ARM_REG_SP), 4)))[0]
                if shape == 'set':
                    assert [a, b, c] == arguments
                    if selector != 0x100:
                        assert bytes(emu.mem_read(c, b)) == ({0x203: b'\x09\x00', 0x204: b'\x03', 0x213: b'\x00'}[a])
                    output = fifth
                elif shape == 'apply':
                    output = a
                elif shape in ['authenticate', 'init']:
                    assert a == arguments[0]; output = b
                elif shape == 'level':
                    assert [a, b] == arguments; emu.mem_write(b, b'\x07'); output = c
                elif shape in ['address', 'resolve']:
                    assert [a, b, c] == arguments
                    if status:
                        emu.mem_write(b, b'\x10\x20\x30\x40\x50\xc0'); emu.mem_write(c, b'\x01')
                    output = fifth
                elif shape == 'reply':
                    assert [a, b] == arguments; output = c
                elif shape == 'void':
                    assert a == arguments[0]
                    if selector == 0x3004:
                        assert struct.unpack('<I', bytes(emu.mem_read(0x20de14, 4)))[0] == arguments[0]
                    calls.append({'selector': hex(api), 'parameter': a}); returned(emu); return
                else:
                    assert [a, b, c] == arguments; output = fifth
                assert 0x202f00 <= output < 0x203000
                emu.mem_write(output, bytes([status])); calls.append({'selector': hex(api), 'parameters': [a, b, c], 'status_output': hex(output)})
                returned(emu)

            cpu.hook_add(UC_HOOK_CODE, hook)
            call(cpu, entry, *arguments)
            assert len(calls) == 1 and (shape == 'void' or cpu.reg_read(UC_ARM_REG_R0) == status)
            results.append({'name': name, 'entry': hex(entry), 'selector': hex(selector), 'mock_result': status, 'passed': True})
    report = {'original_sha256': hashlib.sha256(raw).hexdigest(), 'checks': results,
              'stock_pairing_configuration': stock_pairing_configuration(raw, ram, overlay),
              'stock_link_configuration': stock_link_configuration(raw, ram, overlay),
              'stock_direct_state_callback': stock_direct_state_callback(raw, ram, overlay), 'passed': True,
              'scope': 'Actual Thumb API wrappers, selector and argument/status forwarding only. SystemCall_Stack is a model; no current controller state, raw address, key or identity is read.',
              'completion_verified': False, 'event_generation_producer_verified': False, 'hardware_tested': False, 'firmware_image_created': False, 'flash_ready': False}
    (HERE/'hal-wrapper-checks.json').write_text(json.dumps(report, indent=2)+'\n')
    print(json.dumps(report, indent=2))


if __name__ == '__main__':
    main()
