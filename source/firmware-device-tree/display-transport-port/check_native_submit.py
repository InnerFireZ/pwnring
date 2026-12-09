#!/usr/bin/env python3
"""Extend copied-send proof through real native104 message submission."""
from datetime import datetime, timezone
from pathlib import Path
import hashlib
import json
import struct
import tempfile

from unicorn import UC_HOOK_CODE
from unicorn.arm_const import *

import check_gatt_register as registration
import check_gatt_send as send

HERE, BASE, t = send.HERE, send.BASE, send.t


def captured_pages():
    pages, evidence = registration.captured_pages()
    receipt = json.loads((send.CAPTURES / 'seventeenth-live-read-checks.json').read_text())
    assert receipt['trace_sha256'] == 'f1f295b2f11f056ce136ced51c7d0aea5d31f8c70a90391a5cc7b3a5381efead'
    assert receipt['all_operations_successful'] and receipt['operation_count'] == 17
    assert receipt['uart_restore_acknowledged'] and receipt['address'] == 'XX:XX:XX:XX:XX:XX'
    assert receipt['hardware'] == 'RT11C_V1.0' and receipt['firmware'] == 'RT11C_1.00.12_250610'
    record = next(p for p in receipt['samples'] if p['address'] == '0x8113dc')
    path = send.CAPTURES / 'seventeenth-008113dc.sample'; data = path.read_bytes()
    assert record['repeats_match'] and record['bytes'] == len(data) == 512
    assert hashlib.sha256(data).hexdigest() == record['sha256'] == '7d8da40583da753845ae36adfc726015670c0ba285ffcab2342c30e2f9aece90'
    pages.append((0x8113dc, data)); evidence.append({**record, 'file': str(path.relative_to(BASE))})
    return pages, evidence


def submissions(raw, pages, entry, compiled):
    results = []
    for headroom, accepted in [(21, 1), (22, 1), (22, 0), (22, 2)]:
        cpu = registration.setup(raw, pages, compiled)
        cpu.mem_write(0x207764, struct.pack('<HH', 9, headroom - 3))
        cpu.mem_write(0x207780, b'\x03')
        cpu.mem_write(0x207784, struct.pack('<I', send.RECORDS))
        cpu.mem_write(send.RECORDS + 20, struct.pack('<HH', 0x1234, 23))
        cpu.mem_write(0x2077a0, bytes([2, 0, 2, 0, 0, 0, 0, 0]) + struct.pack('<I', send.SERVICES))
        cpu.mem_write(send.SERVICES + 28 + 12, struct.pack('<I', 0x01020304))
        payload = bytes(range(8)); cpu.mem_write(send.PACKET, payload)
        cpu.mem_write(0x203000, struct.pack('<II', len(payload), 1))
        redzone, queued, freed, native = t.seed(cpu), [], [], []

        def hook(c, address, size, ignored):
            args = [c.reg_read(r) for r in send.REGS]
            if address == 0x81f6b4:
                t.returned(c, 1)
            elif address == 0x810e28:
                assert args[:3] == [9, 8, headroom]
                t.returned(c, send.HEAP)
            elif address == 0x3f848:
                assert args[:3] == [send.HEAP + headroom, send.PACKET, 8]
                c.mem_write(args[0], bytes(c.mem_read(args[1], args[2]))); t.returned(c)
            elif address == 0x813b50:
                assert args[:2] == [send.HEAP, 0]
                header = bytes(c.mem_read(send.HEAP, 22))
                assert struct.unpack_from('<H', header, 0)[0] == 0x104
                assert struct.unpack_from('<II', header, 4) == (0x01020304, 0)
                assert header[12] == 1
                assert struct.unpack_from('<HHHH', header, 14) == (0x1234, 4, 8, headroom)
                assert bytes(c.mem_read(send.HEAP + headroom, 8)) == payload
                queued.append({'message': '0x104', 'header': header.hex(), 'payload_copied': True})
                t.returned(c, accepted)
            elif address == 0x810e48:
                assert args[0] == send.HEAP; freed.append(args[0]); t.returned(c)
            elif address == 0x5aa8:
                t.returned(c)
            elif address == 0x8113dc:
                native.append(hex(address))
            elif address == 0x1000:
                c.emu_stop()
            else:
                registration.readable(raw, pages, compiled, address, size)

        cpu.hook_add(UC_HOOK_CODE, hook)
        for register, value in zip(send.REGS, [0, 1, 4, send.PACKET]):
            cpu.reg_write(register, value)
        cpu.emu_start(entry | 1, 0x1000, count=10000)
        success = bool(headroom >= 22 and accepted)
        assert cpu.reg_read(UC_ARM_REG_PC) == 0x1000
        assert cpu.reg_read(UC_ARM_REG_R0) == int(success)
        assert cpu.mem_read(0x207780, 1)[0] == 3 - int(success)
        assert len(native) == 1 and len(queued) == int(headroom >= 22)
        assert len(freed) == int(not success)
        assert bytes(cpu.mem_read(send.PACKET, 8)) == payload
        t.preserved(cpu, redzone)
        results.append({'header_headroom': headroom, 'queue_result': accepted,
                        'accepted': success, 'queue_calls': queued,
                        'buffer_freed': bool(freed), 'passed': True})
    return results


def main():
    raw = t.ORIGINAL.read_bytes(); assert hashlib.sha256(raw).hexdigest() == t.PIN
    pages, evidence = captured_pages()
    with tempfile.TemporaryDirectory(prefix='pwnring-native-submit-') as directory:
        entry, compiled, _ = send.compile_port(Path(directory))
        results = submissions(raw, pages, entry, compiled)
    sources = [Path(__file__), HERE / 'stock17_gatt.c', HERE / 'check_gatt_send.py', HERE / 'check_gatt_register.py']
    report = {'checked_at_utc': datetime.now(timezone.utc).isoformat(), 'original_stock17_sha256': t.PIN,
              'source_sha256': {str(p.relative_to(t.ROOT)): hashlib.sha256(p.read_bytes()).hexdigest() for p in sources},
              'pages': evidence, 'cases': len(results), 'results': results,
              'proof': 'Compiled port/current native send and real8113dc reject headroom<22 and submit formatted104 message via813b50',
              'substitutions': ['81f6b4 validator', '810e28 allocate', '3f848 copy', '810e48 free', '5aa8 log', '813b50 queue acceptance'],
              'cccd_subscription_enforced_at_this_boundary': False,
              'actual_headroom_initializer_proven': False, 'remote_delivery_proven': False,
              'hardware_tested': False, 'flash_ready': False}
    (HERE / 'native-submit-checks.json').write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps({'cases': len(results), 'real_submit_header_bound_qualified': True,
                      'cccd_gate_proven': False, 'flash_ready': False}))


if __name__ == '__main__':
    main()
