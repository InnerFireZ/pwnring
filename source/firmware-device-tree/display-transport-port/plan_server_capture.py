#!/usr/bin/env python3
"""Derive one minimal current-unit code read from captured dispatcher branches."""
from datetime import datetime, timezone
from pathlib import Path
import hashlib
import json
import sys

HERE = Path(__file__).resolve().parent
HAL = HERE.parent / 'platform-port/hal-check'
CAPTURES = HERE.parent / 'stock-code-probe'
sys.path.insert(0, str(HAL))
import trace_dispatch_routes


def main():
    receipt = json.loads((HAL / 'dispatch-routes.json').read_text())
    names = ['active-dispatcher-0081b8a8-512.sample', 'fourth-0081bc00.sample',
             'fifth-0081baa8.sample', 'fifth-0080e768.sample', 'sixth-0081bd00.sample',
             'sixth-0081c100.sample', 'sixth-0081c000.sample', 'seventh-0081c260.sample']
    assert len(receipt['pages']) == len(names)
    pages, evidence = [], []
    for prior, name in zip(receipt['pages'], names):
        data = (CAPTURES / name).read_bytes()
        assert len(data) == prior['bytes']
        assert hashlib.sha256(data).hexdigest() == prior['sha256']
        pages.append((int(prior['address'], 16), data))
        evidence.append({**prior, 'file': str((CAPTURES / name).relative_to(HERE.parent))})
    traces = []
    for selector, arguments, stop in [(0x3104, [0x82d065], 0x81be00),
                                     (0x3108, [3, 0x37, 4, 0x202300, 16, 1, 0x202320], 0x81be4c)]:
        trace = trace_dispatch_routes.trace(pages, selector, arguments)
        assert int(trace['stop_before_unmeasured']['address'], 16) == stop
        assert 0x81be00 <= stop < 0x81bf00
        assert not any(start <= stop < start + len(data) for start, data in pages)
        traces.append(trace)
    combined = (CAPTURES / names[0]).read_bytes()
    assert combined == (CAPTURES / 'third-0081b8a8.sample').read_bytes() + (CAPTURES / 'third-0081b9a8.sample').read_bytes()
    pointer = (CAPTURES / 'twelfth-002016ac.sample').read_bytes()
    assert pointer == bytes.fromhex('a9b88100')
    report = {
        'prepared_at_utc': datetime.now(timezone.utc).isoformat(),
        'device': 'R11C_1304', 'mac': 'XX:XX:XX:XX:XX:XX',
        'hardware': 'RT11C_V1.0', 'firmware': 'RT11C_1.00.12_250610',
        'purpose': 'Resolve native current-unit server callback-registration3104 and send3108 dispatcher adapters before proposing any lower binding',
        'new_code_range': {'address': '0x81be00', 'bytes': 256, 'repeat': 2},
        'required_existing_guards': [
            {'address': '0x826400', 'bytes': 256, 'repeat': 2, 'must_match': 'Existing exact stock12 anchor in guarded ProbePlan'},
            {'address': '0x4b00', 'bytes': 256, 'repeat': 2, 'must_match': 'word+12=0x2016ac'},
            {'address': '0x2016ac', 'bytes': 4, 'repeat': 2, 'must_match': '0x81b8a9'},
        ],
        'guarded_c0_read_operations_if_standalone': 8,
        'total_operations_if_existing_five_control_operations_unchanged': 13,
        'probe_plan_owner': 'bluetooth_lifecycle; this request does not edit or build its helper',
        'existing_pages': evidence, 'actual_measured_dispatch_traces': traces,
        'sources_sha256': {str(p.relative_to(HERE.parent)): hashlib.sha256(p.read_bytes()).hexdigest()
                           for p in [Path(__file__), HAL / 'trace_dispatch_routes.py', HAL / 'dispatch-routes.json']},
        'after_capture': 'Require exact repeated page and all current-unit guards; load only the returned page and trace to the next actual call/return. Derive lower code targets from those instructions, never SDK offsets.',
        'not_yet_proven': ['Adapter argument decoding after81be00/81be4c', 'Lower send buffer copying and acceptance/credit contract',
                           'Actual callback producer/lifetime/context and connection freshness'],
        'new_ram_or_key_reads': False, 'phone_actions_performed': False,
        'safe_binding_closed': False, 'firmware_image_created': False, 'flash_ready': False,
    }
    (HERE / 'server-capture-request.json').write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps({'new_code_range': report['new_code_range'], 'selectors': ['0x3104', '0x3108'], 'flash_ready': False}))


if __name__ == '__main__':
    main()
