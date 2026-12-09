#!/usr/bin/env python3
"""Resolve v14 current server adapters into exact next native code reads."""
from datetime import datetime, timezone
from pathlib import Path
import hashlib
import json
import struct
import sys

from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_MODE_MCLASS, UC_HOOK_CODE
from unicorn.arm_const import *

HERE = Path(__file__).resolve().parent
BASE = HERE.parent
sys.path.insert(0, str(BASE / 'platform-port/hal-check'))
import trace_dispatch_routes


def adapter(pages, entry, target, arguments, expected, stack_arguments):
    cpu = Uc(UC_ARCH_ARM, UC_MODE_THUMB | UC_MODE_MCLASS)
    cpu.mem_map(0x800000, 0x30000)
    cpu.mem_map(0x200000, 0x20000)
    for address, data in pages:
        cpu.mem_write(address, data)
    values = arguments + [0] * (8 - len(arguments))
    cpu.mem_write(0x202000, struct.pack('<8I', *values))
    cpu.reg_write(UC_ARM_REG_R1, 0x202000)
    cpu.reg_write(UC_ARM_REG_R4, 0x202004)
    cpu.reg_write(UC_ARM_REG_SP, 0x203000)
    cpu.reg_write(UC_ARM_REG_LR, 0x1001)
    calls = []

    def hook(c, address, size, ignored):
        if address == target:
            registers = [c.reg_read(r) for r in (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3)]
            stack = list(struct.unpack('<II', bytes(c.mem_read(c.reg_read(UC_ARM_REG_SP), 8))))
            assert registers[:len(expected)] == expected
            assert stack[:len(stack_arguments)] == stack_arguments
            assert c.reg_read(UC_ARM_REG_R4) == (0x202004 if entry == 0x81be00 else arguments[-1])
            calls.append({'target': hex(target), 'register_arguments': registers[:len(expected)],
                          'stack_arguments': stack[:len(stack_arguments)],
                          'output_pointer_r4': hex(c.reg_read(UC_ARM_REG_R4))})
            c.emu_stop()
        else:
            assert any(start <= address and address + size <= start + len(data) for start, data in pages), hex(address)

    cpu.hook_add(UC_HOOK_CODE, hook)
    cpu.emu_start(entry | 1, 0x1000, count=1000)
    assert len(calls) == 1 and cpu.reg_read(UC_ARM_REG_PC) == target
    return {'adapter_entry': hex(entry), 'input_words': arguments, **calls[0]}


def main():
    prior = json.loads((HERE / 'server-capture-request.json').read_text())
    pages = []
    for record in prior['existing_pages']:
        data = (BASE / record['file']).read_bytes()
        assert hashlib.sha256(data).hexdigest() == record['sha256']
        pages.append((int(record['address'], 16), data))
    capture = json.loads((BASE / 'stock-code-probe/fourteenth-live-read-checks.json').read_text())
    assert capture['trace_sha256'] == 'c4abad018ca5c57fb975705d0c3945ed1bcb38bab57dc99a275db013c1c469ac'
    assert capture['operation_count'] == 17 and capture['all_operations_successful']
    assert capture['uart_restore_acknowledged'] and capture['address'] == prior['mac']
    assert capture['hardware'] == prior['hardware'] and capture['firmware'] == prior['firmware']
    page = (BASE / 'stock-code-probe/fourteenth-0081be00.sample').read_bytes()
    digest = hashlib.sha256(page).hexdigest()
    assert digest == '51dc4148c8838755272a5b9efeb323af24cd6f0b3c94adcdd6f6f83144b5fa93'
    record = next(p for p in capture['samples'] if p['address'] == '0x81be00')
    assert record['sha256'] == digest and record['repeats_match'] and len(page) == 256
    pages.append((0x81be00, page))
    traces = []
    for selector, arguments, target in [
        (0x3104, [0x82d065], 0x82157c),
        (0x3108, [3, 0x37, 4, 0x202300, 16, 1, 0x202320], 0x8216a8),
        (0x3102, [0x202300, 0x202400, 308, 0x850101, 0x850201, 0x850301, 0x202320], 0x820b30),
    ]:
        trace = trace_dispatch_routes.trace(pages, selector, arguments)
        assert int(trace['stop_before_unmeasured']['address'], 16) == target
        traces.append(trace)
    abis = [
        adapter(pages, 0x81be00, 0x82157c, [0x82d065], [0x82d065], []),
        adapter(pages, 0x81be00, 0x82157c, [0], [0], []),
        adapter(pages, 0x81be4c, 0x8216a8, [3, 0x37, 4, 0x202300, 16, 1, 0x202320], [3, 0x37, 4, 0x202300], [16, 1]),
        adapter(pages, 0x81be4c, 0x8216a8, [0x123, 0x137, 0x10004, 0x202300, 0x10010, 0x101, 0x202320], [0x23, 0x37, 4, 0x202300], [16, 1]),
        adapter(pages, 0x81bdc0, 0x820b30, [0x202300, 0x202400, 308, 0x850101, 0x850201, 0x850301, 0x202320], [0x202300, 0x202400, 308, 0x850101], [0x850201, 0x850301]),
        adapter(pages, 0x81bdc0, 0x820b30, [0x202300, 0x202400, 0x10134, 0x850101, 0x850201, 0x850301, 0x202320], [0x202300, 0x202400, 308, 0x850101], [0x850201, 0x850301]),
    ]
    # Exact measured branch immediates, including shared return paths still unread.
    for address, expected in [(0x81be06, '06e3'), (0x81be66, 'b5e6')]:
        assert page[address - 0x81be00:address - 0x81be00 + 2].hex() == expected
    next_ranges = [
        {'address': '0x82157c', 'bytes': 256, 'repeat': 2, 'edge': '3104 adapter81be02 BL; general callback registration'},
        {'address': '0x8216a8', 'bytes': 256, 'repeat': 2, 'edge': '3108 adapter81be62 BL; native send data'},
        {'address': '0x820b30', 'bytes': 256, 'repeat': 2, 'edge': '3102 adapter81bdd6 BL; actual service registration'},
        {'address': '0x81bbd4', 'bytes': 64, 'repeat': 2, 'edge': '3102 branch81bdda and3108 branch81be66; shared output return'},
        {'address': '0x81c416', 'bytes': 32, 'repeat': 2, 'edge': '3104 branch81be06; common dispatcher exit'},
    ]
    report = {'prepared_at_utc': datetime.now(timezone.utc).isoformat(),
              'identity': {k: prior[k] for k in ('device', 'mac', 'hardware', 'firmware')},
              'verified_live_receipt': 'stock-code-probe/fourteenth-live-read-checks.json',
              'adapter_page_sha256': digest, 'measured_dispatch_routes': traces,
              'native_abi_observations': abis, 'next_exact_code_ranges': next_ranges,
              'retained_guards': prior['required_existing_guards'],
              'no_safe_binding_yet_reason': 'Adapters resolve exact native ABIs, but lower bodies and shared return remain unread; no send-copy/acceptance/resource or callback ownership inference',
              'sources_sha256': {str(p.relative_to(BASE)): hashlib.sha256(p.read_bytes()).hexdigest()
                                 for p in [Path(__file__), BASE / 'platform-port/hal-check/trace_dispatch_routes.py']},
              'phone_actions_performed': False, 'production_binding_added': False,
              'firmware_image_created': False, 'flash_ready': False}
    (HERE / 'server-lower-capture-request.json').write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps({'actual_native_targets': ['0x82157c', '0x8216a8', '0x820b30'],
                      'native_abi_observations': len(abis), 'next_code_ranges': next_ranges, 'flash_ready': False}))


if __name__ == '__main__':
    main()
