#!/usr/bin/env python3
"""Local captured notification path through native queue acceptance; no device IO."""
from datetime import datetime, timezone
from pathlib import Path
import hashlib
import json
import struct

from unicorn import UC_HOOK_CODE
from unicorn.arm_const import *

import check_gatt_register as registration
import check_native_submit as submit
import check_gatt_send as send

HERE, BASE, t = send.HERE, send.BASE, send.t


def captured_pages():
    pages, evidence = submit.captured_pages()
    receipt = json.loads((send.CAPTURES / 'eighteenth-live-read-checks.json').read_text())
    assert receipt['trace_sha256'] == '89ce98f69dd90157f7620a7a1601697205d92a360ed486449651c18b33e80c9f'
    assert receipt['all_operations_successful'] and receipt['operation_count'] == 15
    assert receipt['uart_restore_acknowledged'] and receipt['address'] == 'XX:XX:XX:XX:XX:XX'
    assert receipt['hardware'] == 'RT11C_V1.0' and receipt['firmware'] == 'RT11C_1.00.12_250610'
    record = next(p for p in receipt['samples'] if p['address'] == '0x813afc')
    path = send.CAPTURES / 'eighteenth-00813afc.sample'; data = path.read_bytes()
    assert record['repeats_match'] and len(data) == record['bytes'] == 512
    assert hashlib.sha256(data).hexdigest() == record['sha256'] == '65f433f056f6159040351d3791a68f8ee640221ddccda2988dc6c035aa6555a8'
    # Only the already captured notification enqueue body is relevant here.
    pages.append((0x813b50, data[0x54:0x104]))
    evidence.append({**record, 'used_code_range': '813b50..813c00', 'file': str(path.relative_to(BASE))})
    return pages, evidence


def notifications(raw, pages):
    results = []
    for ready, queue_result in [(0, 1), (1, 0), (1, 1), (1, 2)]:
        cpu = registration.setup(raw, pages)
        cpu.mem_write(0x207764, struct.pack('<HH', 9, 19))
        cpu.mem_write(0x207780, b'\x03')
        cpu.mem_write(0x207784, struct.pack('<I', send.RECORDS))
        cpu.mem_write(send.RECORDS + 20, struct.pack('<HH', 0x1234, 23))
        cpu.mem_write(0x2077a0, bytes([2, 0, 2, 0, 0, 0, 0, 0]) + struct.pack('<I', send.SERVICES))
        cpu.mem_write(send.SERVICES + 28 + 12, struct.pack('<I', 0x01020304))
        cpu.mem_write(0x209bde, b'\x00'); cpu.mem_write(0x209be7, b'\x01')
        cpu.mem_write(0x20770c, b'\x07')
        packet = bytes(range(16)); cpu.mem_write(send.PACKET, packet)
        redzone, calls, queued = t.seed(cpu), [], []

        def hook(c, address, size, ignored):
            args = [c.reg_read(r) for r in send.REGS]
            if address == 0x81f6b4:
                t.returned(c, 1)
            elif address == 0x810e28:
                assert args[:3] == [9, 16, 22]
                t.returned(c, send.HEAP)
            elif address == 0x3f848:
                assert args[:3] == [send.HEAP + 22, send.PACKET, 16]
                c.mem_write(args[0], bytes(c.mem_read(args[1], args[2]))); t.returned(c)
            elif address == 0x810354:
                t.returned(c, ready)
            elif address == 0x811b38:
                assert args[0] == send.HEAP
                t.returned(c, 0)
            elif address == 0x810204:
                assert args[0] == 7
                descriptor = bytes(c.mem_read(args[1], 16))
                assert struct.unpack_from('<H', descriptor, 0)[0] == 0x100
                assert struct.unpack_from('<HHH', descriptor, 4) == (1, 0, 64)
                assert struct.unpack_from('<I', descriptor, 12)[0] == send.HEAP
                header = bytes(c.mem_read(send.HEAP, 22))
                assert struct.unpack_from('<H', header, 0)[0] == 0x104
                assert struct.unpack_from('<HHHH', header, 14) == (0x1234, 4, 16, 22)
                assert bytes(c.mem_read(send.HEAP + 22, 16)) == packet
                queued.append({'queue_id': 7, 'descriptor': descriptor.hex(), 'native_message': '104', 'packet_copy': packet.hex()})
                t.returned(c, queue_result)
            elif address in (0x80fdd8, 0x810e48):
                assert args[0] == send.HEAP
                calls.append(hex(address)); t.returned(c)
            elif address == 0x5aa8:
                t.returned(c)
            elif address == 0x1000:
                c.emu_stop()
            else:
                registration.readable(raw, pages, [], address, size)

        cpu.hook_add(UC_HOOK_CODE, hook)
        cpu.reg_write(UC_ARM_REG_R0, send.PACKET); cpu.reg_write(UC_ARM_REG_R1, 16)
        cpu.emu_start(0x82defd, 0x1000, count=10000)
        success = bool(ready and queue_result)
        assert cpu.reg_read(UC_ARM_REG_PC) == 0x1000
        assert cpu.reg_read(UC_ARM_REG_R0) == int(success)
        assert cpu.mem_read(0x207780, 1)[0] == 3 - int(success)
        assert len(queued) == int(bool(ready))
        expected_cleanup = ['0x810e48'] if not ready else ([] if queue_result else ['0x80fdd8', '0x810e48'])
        assert calls == expected_cleanup
        assert bytes(cpu.mem_read(send.PACKET, 16)) == packet
        t.preserved(cpu, redzone)
        results.append({'native_stack_ready': ready, 'queue_result': queue_result,
                        'accepted': success, 'queued': queued,
                        'native_cleanup_calls': calls, 'passed': True})
    return results


def main():
    raw = t.ORIGINAL.read_bytes(); assert hashlib.sha256(raw).hexdigest() == t.PIN
    pages, evidence = captured_pages()
    results = notifications(raw, pages)
    assert t.ORIGINAL.read_bytes() == raw
    report = {'checked_at_utc': datetime.now(timezone.utc).isoformat(), 'original_stock17_sha256': t.PIN,
              'source_sha256': {str(Path(__file__).relative_to(t.ROOT)): hashlib.sha256(Path(__file__).read_bytes()).hexdigest()},
              'pages': evidence, 'cases': len(results), 'results': results,
              'proof': 'Actual16-byte UART submit/current native copied send104/813b50 enqueue and return; original caller packet preserved',
              'substitutions': ['81f6b4 connection predicate', '810e28 allocate', '3f848 copy', '810354 stack-ready predicate',
                                '811b38 log lookup', '810204 queue result', '80fdd8/810e48 native cleanup boundaries', '5aa8 log'],
              'limits': ['No CCCD state or subscription check exists in these measured outgoing functions',
                         'Queue descriptor copying/processing and distinct native cleanup internals not inferred',
                         'No callback provenance, lifecycle, epoch or authentication analysis performed'],
              'runtime_notify_binding_qualified': False, 'hardware_tested': False, 'flash_ready': False}
    (HERE / 'notify-queue-checks.json').write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps({'cases': len(results), 'copied_native_queue_acceptance_qualified': True,
                      'runtime_notify_binding_qualified': False, 'flash_ready': False}))


if __name__ == '__main__':
    main()
