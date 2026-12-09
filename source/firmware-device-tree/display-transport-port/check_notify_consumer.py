#!/usr/bin/env python3
"""Execute pinned stock17 notification scheduling/draining; no phone or radio."""
from pathlib import Path
from datetime import datetime, timezone
import hashlib
import json
import struct

from unicorn import UC_HOOK_CODE
from unicorn.arm_const import UC_ARM_REG_LR, UC_ARM_REG_R0, UC_ARM_REG_R1

import check_native_transport as transport

HERE = Path(__file__).resolve().parent
UART = 0x209c20
OTA = 0x20a428
OTA_DATA = 0x201000


def fixture(raw, ram, boot, uart=(0, 0), ota=(0, 0), retry=0, scheduled=1):
    cpu = transport.stock.setup(raw, ram, boot)
    cpu.mem_write(UART, struct.pack('<BBHH', scheduled, retry, *uart))
    for index in range(128):
        cpu.mem_write(UART + 6 + 16 * index, bytes([index]) * 16)
    cpu.mem_write(OTA, struct.pack('<HH8BI', *ota, *range(1, 9), OTA_DATA))
    for index in range(8):
        cpu.mem_write(OTA_DATA + 182 * index, bytes([128 + index]) * 182)
    return cpu


def drain(raw, ram, boot):
    results = []
    cases = [
        ('empty_preserves_retry', (0, 0), (0, 0), 9, [], [], (0, 0, 9)),
        ('uart_one', (3, 4), (0, 0), 9, [1], [], (4, 0, 0)),
        ('uart_wrap', (127, 1), (0, 0), 0, [1, 1], [], (1, 0, 0)),
        ('uart_fail', (3, 4), (0, 0), 0, [0], [20], (3, 0, 1)),
        ('uart_retry_19', (3, 4), (0, 0), 19, [0], [20], (3, 0, 20)),
        ('uart_drop_20', (3, 5), (0, 0), 20, [0], [], (5, 0, 20)),
        ('uart_only_one_is_success', (3, 4), (0, 0), 0, [2], [20], (3, 0, 1)),
        ('success_resets_old_retry', (3, 5), (0, 0), 20, [1, 0], [20], (4, 0, 1)),
        ('ota_one', (0, 0), (3, 4), 19, [1], [], (0, 4, 0)),
        ('ota_wrap', (0, 0), (7, 1), 0, [1, 1], [], (0, 1, 0)),
        ('ota_fail', (0, 0), (3, 4), 0, [0], [20], (0, 3, 1)),
        ('ota_drop_20', (0, 0), (3, 5), 20, [0], [], (0, 5, 20)),
        ('uart_failure_consumes_ota_retry_budget', (3, 4), (3, 4), 19,
         [0, 0], [20], (3, 4, 20)),
        ('ota_success_resets_uart_retry_budget', (3, 4), (3, 4), 19,
         [0, 1], [20], (3, 4, 0)),
        ('uart_drop_does_not_skip_ota', (3, 4), (3, 4), 20,
         [0, 1], [], (4, 4, 0)),
    ]
    for name, uart, ota, retry, status, delays, expected in cases:
        cpu = fixture(raw, ram, boot, uart, ota, retry)
        redzone = transport.seed(cpu)
        before_uart = bytes(cpu.mem_read(UART + 6, 2048))
        before_ota = bytes(cpu.mem_read(OTA_DATA, 8 * 182))
        seen, waits = [], []

        def hook(c, address, size, ignored):
            if address in (0x82defc, 0x82db9c):
                pointer = c.reg_read(UC_ARM_REG_R0)
                length = c.reg_read(UC_ARM_REG_R1)
                queue = 'uart' if address == 0x82defc else 'ota'
                index = int.from_bytes(c.mem_read(UART + 2 if queue == 'uart' else OTA, 2), 'little')
                assert pointer == (UART + 6 + 16 * index if queue == 'uart' else OTA_DATA + 182 * index)
                assert length == (16 if queue == 'uart' else index + 1)
                assert bytes(c.mem_read(pointer, length)) == bytes([index if queue == 'uart' else 128 + index]) * length
                assert len(seen) < len(status), 'Unexpected additional submission'
                seen.append({'queue': queue, 'index': index, 'bytes': length, 'status': status[len(seen)]})
                transport.returned(c, seen[-1]['status'])
            elif address == 0x13146:
                waits.append(c.reg_read(UC_ARM_REG_R0))
                transport.returned(c)
            elif address < 0x40000 and address != 0x1000:
                raise AssertionError('Unexpected ROM call ' + hex(address))

        cpu.hook_add(UC_HOOK_CODE, hook)
        transport.stock.call(cpu, 0x82df9c)
        actual = (int.from_bytes(cpu.mem_read(UART + 2, 2), 'little'),
                  int.from_bytes(cpu.mem_read(OTA, 2), 'little'),
                  cpu.mem_read(UART + 1, 1)[0])
        assert actual == expected, (name, actual, expected)
        assert waits == delays and len(seen) == len(status), name
        assert cpu.mem_read(UART, 1) == b'\0'
        assert int.from_bytes(cpu.mem_read(UART + 4, 2), 'little') == uart[1]
        assert int.from_bytes(cpu.mem_read(OTA + 2, 2), 'little') == ota[1]
        assert bytes(cpu.mem_read(UART + 6, 2048)) == before_uart
        assert bytes(cpu.mem_read(OTA_DATA, 8 * 182)) == before_ota
        transport.preserved(cpu, redzone)
        results.append({'name': name, 'submissions': seen, 'delay_arguments': waits,
                        'final_uart_read_ota_read_retry': actual, 'passed': True})
    return results


def scheduling(raw, ram, boot):
    results = []
    # APP queue status is modeled; native latch and both wake helpers execute.
    for name, entry, scheduled, uart, ota, accepted, repeats, expected_wakes, final_flag in [
        ('wake_rejected_then_coalesced', 0x82df16, 0, (0, 1), (0, 0), 0, 2, 1, 1),
        ('wake_accepted_then_coalesced', 0x82df16, 0, (0, 1), (0, 0), 1, 2, 1, 1),
        ('probe_uart_pending_does_not_latch', 0x82df36, 0, (0, 1), (0, 0), 1, 2, 2, 0),
        ('probe_ota_pending', 0x82df36, 0, (0, 0), (0, 1), 1, 1, 1, 0),
        ('probe_empty', 0x82df36, 0, (0, 0), (0, 0), 1, 1, 0, 0),
        ('probe_suppressed_by_latch', 0x82df36, 1, (0, 1), (0, 0), 1, 1, 0, 1),
    ]:
        cpu = fixture(raw, ram, boot, uart, ota, scheduled=scheduled)
        before = bytes(cpu.mem_read(UART + 1, 2053))
        redzone, wakes = transport.seed(cpu), []

        def hook(c, address, size, ignored):
            if address == 0x826898:
                pointer = c.reg_read(UC_ARM_REG_R0)
                assert bytes(c.mem_read(pointer, 4)) == struct.pack('<HH', 14, 13)
                wakes.append(cpu.mem_read(UART, 1)[0])
                transport.returned(c, accepted)
            elif address < 0x40000 and address != 0x1000:
                raise AssertionError('Unexpected ROM call ' + hex(address))

        cpu.hook_add(UC_HOOK_CODE, hook)
        for _ in range(repeats):
            cpu.reg_write(UC_ARM_REG_LR, 0x1001)
            transport.stock.call(cpu, entry)
            transport.preserved(cpu, redzone)
        if name == 'wake_rejected_then_coalesced':
            cpu.reg_write(UC_ARM_REG_LR, 0x1001)
            transport.stock.call(cpu, 0x82df36)
            transport.preserved(cpu, redzone)
        assert len(wakes) == expected_wakes and cpu.mem_read(UART, 1)[0] == final_flag, name
        assert bytes(cpu.mem_read(UART + 1, 2053)) == before
        results.append({'name': name, 'app_enqueue_result': accepted,
                        'wake_count': len(wakes), 'latch_seen_by_app_enqueue': wakes,
                        'final_scheduled_flag': final_flag, 'passed': True})
    return results


def callback_probe(raw, ram, boot):
    results = []
    for cause, scheduled, expected_wakes in [(0, 0, 1), (1, 0, 0), (0, 1, 0)]:
        cpu = fixture(raw, ram, boot, uart=(0, 1), scheduled=scheduled)
        event = bytes([1, 0, 0, 0, 0, 0, 0, 0]) + struct.pack('<H', cause)
        cpu.mem_write(0x202000, event)
        redzone, wakes = transport.seed(cpu), []

        def hook(c, address, size, ignored):
            if address == 0x826898:
                assert bytes(c.mem_read(c.reg_read(UC_ARM_REG_R0), 4)) == struct.pack('<HH', 14, 13)
                wakes.append(True)
                transport.returned(c, 1)
            elif address == 0x5aa8:
                transport.returned(c)
            elif address < 0x40000 and address != 0x1000:
                raise AssertionError('Unexpected ROM call ' + hex(address))

        cpu.hook_add(UC_HOOK_CODE, hook)
        transport.stock.call(cpu, 0x82d064, 0xff, 0x202000)
        assert len(wakes) == expected_wakes
        assert bytes(cpu.mem_read(0x202000, len(event))) == event
        assert cpu.mem_read(UART, 1)[0] == scheduled
        transport.preserved(cpu, redzone)
        results.append({'service_argument': 255, 'event_first_byte': 1,
                        'event_u16_at_8': cause, 'scheduled_flag': scheduled,
                        'wake_count': len(wakes), 'passed': True})
    return results


def reset(raw, ram, boot):
    results = []
    for scheduled, retry in [(0, 0), (1, 20)]:
        cpu = fixture(raw, ram, boot, uart=(3, 4), ota=(3, 4),
                      scheduled=scheduled, retry=retry)
        redzone, zero_calls = transport.seed(cpu), []
        before_ota_data = bytes(cpu.mem_read(0x20a96c, 8 * 182))

        def hook(c, address, size, ignored):
            if address == 0x3f914:
                pointer, length = c.reg_read(UC_ARM_REG_R0), c.reg_read(UC_ARM_REG_R1)
                assert (pointer, length) == (UART + 2, 2052)
                zero_calls.append([pointer, length])
                c.mem_write(pointer, bytes(length))
                transport.returned(c)
            elif address < 0x40000 and address != 0x1000:
                raise AssertionError('Unexpected ROM call ' + hex(address))

        cpu.hook_add(UC_HOOK_CODE, hook)
        transport.stock.call(cpu, 0x82e048)
        assert len(zero_calls) == 1
        assert bytes(cpu.mem_read(UART, 2)) == bytes([scheduled, retry])
        assert bytes(cpu.mem_read(UART + 2, 2052)) == bytes(2052)
        assert bytes(cpu.mem_read(OTA, 16)) == bytes(12) + struct.pack('<I', 0x20a96c)
        assert bytes(cpu.mem_read(0x20a96c, 8 * 182)) == before_ota_data
        transport.preserved(cpu, redzone)
        results.append({'scheduled_preserved': scheduled, 'retry_preserved': retry,
                        'uart_zero_arguments': zero_calls[0], 'ota_data_pointer': '20a96c',
                        'ota_payload_not_cleared': True, 'passed': True})
    return results


def main():
    raw = transport.ORIGINAL.read_bytes()
    assert hashlib.sha256(raw).hexdigest() == transport.PIN
    transport.stock.validate(raw)
    ram, boot, _ = transport.stock.initialize(raw)
    results = {'drain': drain(raw, ram, boot), 'scheduling': scheduling(raw, ram, boot),
               'callback_probe': callback_probe(raw, ram, boot), 'reset': reset(raw, ram, boot)}
    assert transport.ORIGINAL.read_bytes() == raw
    sources = [Path(__file__), Path(transport.__file__), transport.BASE / 'prepare.py',
               transport.BASE / 'platform-port/check_stock_ports.py']
    report = {
        'checked_at_utc': datetime.now(timezone.utc).isoformat(),
        'original_sha256': transport.PIN,
        'source_sha256': {str(p.relative_to(transport.ROOT)): hashlib.sha256(p.read_bytes()).hexdigest() for p in sources},
        'cases': sum(map(len, results.values())), 'results': results,
        'native_entries': ['82df9c drain both queues', '82df16 coalescing wake',
                           '82df36 pending-queue probe', '82d064 generic server callback',
                           '82e048 reset and 82e4f8 fixed-buffer getter'],
        'substitutions': ['82defc UART server submission return', '82db9c OTA server submission return',
                          '13146 delay argument only; elapsed time/context unproven',
                          '826898 APP enqueue return', '3f914 zero helper and 5aa8 log'],
        'delivery_completion_proven': False, 'lower_send_copy_or_lifetime_proven': False,
        'actual_concurrency_or_thread_context_proven': False,
        'hardware_tested': False, 'firmware_image_created': False, 'flash_ready': False,
    }
    (HERE / 'notify-consumer-checks.json').write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps({'cases': report['cases'], 'passed': True, 'flash_ready': False}))


if __name__ == '__main__':
    main()
