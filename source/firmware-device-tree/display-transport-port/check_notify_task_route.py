#!/usr/bin/env python3
"""Pinned stock17 APP notification routes; RTOS queues explicitly substituted."""
from datetime import datetime, timezone
from pathlib import Path
import hashlib
import json
import struct

from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_READ
from unicorn.arm_const import *

import check_notify_consumer as consumer

t = consumer.transport
UART = consumer.UART
EVENT_SLOT = 0x208758
EVENT_HANDLE, IO_HANDLE = 0x13572468, 0x24681357
MESSAGE = struct.pack('<HHI', 14, 13, 0)
HERE = Path(__file__).resolve().parent


def setup(raw, ram, boot):
    cpu = consumer.fixture(raw, ram, boot, uart=(0, 1), scheduled=0)
    cpu.mem_write(EVENT_SLOT, struct.pack('<II', EVENT_HANDLE, IO_HANDLE))
    return cpu


def routes(raw, ram, boot):
    results = []
    for io_ok, event_ok in [(0, 1), (1, 0), (1, 1)]:
        cpu = setup(raw, ram, boot)
        phase, sends, io_messages, app_events, path, submissions = ['wake'], [], [], [], [], []
        redzone = t.seed(cpu)

        def hook(c, address, size, ignored):
            if address == 0x12ed6:
                handle, pointer, wait = [c.reg_read(r) for r in t.REGS[:3]]
                assert wait == 0
                if handle == IO_HANDLE:
                    message = bytes(c.mem_read(pointer, 8))
                    assert message[:4] == MESSAGE[:4]
                    sends.append('io')
                    if io_ok:
                        io_messages.append(message)
                    t.returned(c, io_ok)
                else:
                    assert handle == EVENT_HANDLE and bytes(c.mem_read(pointer, 1)) == b'\x02'
                    sends.append('event2')
                    if event_ok:
                        app_events.append(2)
                    t.returned(c, event_ok)
            elif address == 0x12f32:
                assert phase[0] == 'app'
                handle, pointer, wait = [c.reg_read(r) for r in t.REGS[:3]]
                assert handle == IO_HANDLE and wait == 0
                assert io_messages
                c.mem_write(pointer, io_messages.pop(0))
                t.returned(c, 1)
            elif address == 0x82defc:
                pointer, length = c.reg_read(UC_ARM_REG_R0), c.reg_read(UC_ARM_REG_R1)
                assert pointer == UART + 6 and length == 16
                submissions.append(bytes(c.mem_read(pointer, length)).hex())
                t.returned(c, 1)
            elif address == 0x5aa8:
                t.returned(c)
            elif address == 0x826842 and phase[0] == 'app':
                c.emu_stop()
            elif address in (0x826862, 0x82cfd6, 0x82d1f6, 0x83e8fc, 0x82df9c):
                path.append(hex(address))
            elif address < 0x40000 and address != 0x1000:
                raise AssertionError('Unexpected ROM ' + hex(address))

        cpu.hook_add(UC_HOOK_CODE, hook)
        t.stock.call(cpu, 0x82df16)
        assert sends == (['io'] if not io_ok else ['io', 'event2'])
        assert len(io_messages) == io_ok and len(app_events) == io_ok * event_ok
        assert cpu.mem_read(UART, 1) == b'\x01'
        t.preserved(cpu, redzone)
        # A successful generic callback still cannot recover the latched failure.
        event = b'\x01' + bytes(9)
        cpu.mem_write(0x202000, event)
        cpu.reg_write(UC_ARM_REG_LR, 0x1001)
        t.stock.call(cpu, 0x82d064, 0xff, 0x202000)
        assert len(sends) == (1 if not io_ok else 2)
        t.preserved(cpu, redzone)
        if io_ok:
            # For event-send failure this is an explicit later event2, not an
            # assertion that the live RTOS necessarily supplies one.
            phase[0] = 'app'
            cpu.mem_write(0x203004, b'\x02')
            cpu.reg_write(UC_ARM_REG_R4, EVENT_SLOT - 4)
            cpu.reg_write(UC_ARM_REG_R6, 0x6a)
            cpu.emu_start(0x826855, 0x1000, count=10000)
            assert cpu.reg_read(UC_ARM_REG_PC) == 0x826842
            assert cpu.reg_read(UC_ARM_REG_SP) == 0x203000
            assert path == ['0x826862', '0x82cfd6', '0x82d1f6', '0x83e8fc', '0x82df9c']
            assert not io_messages and len(submissions) == 1
            assert cpu.mem_read(UART, 1) == b'\0'
            assert int.from_bytes(cpu.mem_read(UART + 2, 2), 'little') == 1
        results.append({'io_enqueue_result': io_ok, 'event_enqueue_result': event_ok,
                        'enqueue_attempts': sends, 'initially_posted_events': app_events,
                        'callback_did_not_retry_latched_wake': True,
                        'later_event2_explicitly_supplied': bool(io_ok),
                        'actual_app_instruction_path': path,
                        'uart_submissions': submissions, 'passed': True})
    return results


def task_controls(raw, ram, boot):
    results = []
    for available, message in [(False, MESSAGE), (True, struct.pack('<HHI', 17, 13, 0))]:
        cpu = setup(raw, ram, boot)
        cpu.mem_write(UART, b'\x01')
        cpu.mem_write(0x203004, b'\x02')
        cpu.reg_write(UC_ARM_REG_R4, EVENT_SLOT - 4)
        cpu.reg_write(UC_ARM_REG_R6, 0x6a)
        dispatched = []

        def hook(c, address, size, ignored):
            if address == 0x826842:
                c.emu_stop()
            elif address == 0x12f32:
                assert c.reg_read(UC_ARM_REG_R0) == IO_HANDLE
                assert c.reg_read(UC_ARM_REG_R2) == 0
                if available:
                    c.mem_write(c.reg_read(UC_ARM_REG_R1), message)
                t.returned(c, int(available))
            elif address in (0x82cfd6, 0x82d1f6, 0x82df9c):
                dispatched.append(hex(address))
            elif address < 0x40000 and address != 0x1000:
                raise AssertionError('Unexpected ROM ' + hex(address))

        cpu.hook_add(UC_HOOK_CODE, hook)
        cpu.emu_start(0x826855, 0x1000, count=10000)
        assert cpu.reg_read(UC_ARM_REG_PC) == 0x826842
        assert dispatched == (['0x82cfd6'] if available else [])
        assert cpu.mem_read(UART, 1) == b'\x01'
        results.append({'io_message_available': available, 'io_message_type': int.from_bytes(message[:2], 'little'),
                        'dispatched': dispatched, 'scheduled_flag_unchanged': True, 'passed': True})
    return results


def callback_fields(raw, ram, boot):
    results = []
    for middle, cause in [(bytes(7), 0), (b'\xff' * 7, 0), (bytes(7), 1)]:
        cpu = setup(raw, ram, boot)
        packet = b'\x01' + middle + struct.pack('<H', cause)
        cpu.mem_write(0x202000, packet)
        reads, wakes = [], []

        def read(c, access, address, size, value, ignored):
            reads.append([address - 0x202000, size])

        def hook(c, address, size, ignored):
            if address == 0x826898:
                wakes.append(True)
                t.returned(c, 1)
            elif address == 0x5aa8:
                t.returned(c)
            elif address < 0x40000 and address != 0x1000:
                raise AssertionError('Unexpected ROM ' + hex(address))

        cpu.hook_add(UC_HOOK_CODE, hook)
        cpu.hook_add(UC_HOOK_MEM_READ, read, begin=0x202000, end=0x202009)
        t.stock.call(cpu, 0x82d064, 0xff, 0x202000)
        assert reads == [[0, 1], [8, 2]]
        assert len(wakes) == int(cause == 0)
        results.append({'input_hex': packet.hex(), 'input_reads_offset_size': reads,
                        'wake_count': len(wakes), 'passed': True})
    return results


def registration(raw, ram, boot):
    cpu = setup(raw, ram, boot)
    calls = []

    def hook(c, address, size, ignored):
        if address == 0x4926:
            selector, callback = c.reg_read(UC_ARM_REG_R0), c.reg_read(UC_ARM_REG_R1)
            assert (selector, callback) == (0x3104, 0x82d065)
            calls.append({'selector': hex(selector), 'callback': hex(callback)})
            t.returned(c)
        elif address < 0x40000 and address != 0x1000:
            raise AssertionError('Unexpected ROM ' + hex(address))

    cpu.hook_add(UC_HOOK_CODE, hook)
    cpu.emu_start(0x82d8c5, 0x82d8ca, count=1000)
    assert cpu.reg_read(UC_ARM_REG_PC) == 0x82d8ca
    assert cpu.reg_read(UC_ARM_REG_SP) == 0x203000 and len(calls) == 1
    return [{'initialization_slice': '82d8c4..82d8ca', 'calls': calls, 'passed': True}]


def send_selector(raw, ram, boot):
    results = []
    for accepted in [0, 1]:
        cpu = setup(raw, ram, boot)
        packet = bytes(range(16))
        cpu.mem_write(0x202000, packet)
        cpu.mem_write(0x203000, struct.pack('<II', 16, 1))
        redzone, calls = t.seed(cpu), []

        def hook(c, address, size, ignored):
            if address == 0x4926:
                args = [c.reg_read(r) for r in t.REGS]
                assert args == [0x3108, 3, 0x37, 4]
                pointer, length, kind, output = struct.unpack('<IIII', bytes(c.mem_read(c.reg_read(UC_ARM_REG_SP), 16)))
                assert (pointer, length, kind) == (0x202000, 16, 1)
                assert output == c.reg_read(UC_ARM_REG_SP) + 16
                calls.append({'selector': hex(args[0]), 'connection': args[1],
                              'service': args[2], 'attribute': args[3], 'bytes': length, 'kind': kind})
                c.mem_write(output, bytes([accepted]))
                t.returned(c, 0xfefefefe)
            elif address < 0x40000 and address != 0x1000:
                raise AssertionError('Unexpected ROM ' + hex(address))

        cpu.hook_add(UC_HOOK_CODE, hook)
        t.stock.call(cpu, 0x83c0d2, 3, 0x37, 4, 0x202000)
        assert cpu.reg_read(UC_ARM_REG_R0) == accepted and len(calls) == 1
        assert bytes(cpu.mem_read(0x202000, 16)) == packet
        t.preserved(cpu, redzone)
        results.append({'output_byte': accepted, 'calls': calls, 'passed': True})
    return results


def main():
    raw = t.ORIGINAL.read_bytes()
    assert hashlib.sha256(raw).hexdigest() == t.PIN
    t.stock.validate(raw)
    ram, boot, _ = t.stock.initialize(raw)
    results = {'routes': routes(raw, ram, boot), 'task_controls': task_controls(raw, ram, boot),
               'callback_fields': callback_fields(raw, ram, boot), 'registration': registration(raw, ram, boot),
               'send_selector': send_selector(raw, ram, boot)}
    assert t.ORIGINAL.read_bytes() == raw
    header = t.ROOT / 'analysis/hid-project/keyboard-port/profile_server.h'
    sources = [Path(__file__), Path(consumer.__file__), Path(t.__file__),
               t.BASE / 'prepare.py', t.BASE / 'platform-port/check_stock_ports.py', header]
    report = {'checked_at_utc': datetime.now(timezone.utc).isoformat(), 'original_sha256': t.PIN,
              'source_sha256': {str(p.relative_to(t.ROOT)): hashlib.sha256(p.read_bytes()).hexdigest() for p in sources},
              'cases': sum(map(len, results.values())), 'results': results,
              'substitutions': ['12ed6 RTOS send results and queue-copy model', '12f32 IO receive result and copy',
                                '82defc UART submission accepted', '5aa8 log',
                                '4926 callback registration3104 and send3108 output byte'],
              'limits': ['APP path begins at verified task event branch826854 after initialization; actual RTOS scheduling unproven',
                         'Later event2 after rejected event send is explicitly supplied; no eventual wake guarantee',
                         'SDK header names event1 SEND_DATA_COMPLETE with credits/connection/service/attribute/cause fields; actual lower producer/layout/lifetime unproven',
                         'No lower send buffer-copy, controller credit accounting or remote delivery proof'],
              'hardware_tested': False, 'firmware_image_created': False, 'runtime_notify_bindable': False, 'flash_ready': False}
    (HERE / 'notify-task-route-checks.json').write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps({'cases': report['cases'], 'passed': True, 'flash_ready': False}))


if __name__ == '__main__':
    main()
