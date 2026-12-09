#!/usr/bin/env python3
"""Bounded, read-only extraction of current stock17 HID format evidence."""
from collections import defaultdict
from pathlib import Path
import hashlib
import json
import struct
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_LITTLE_ENDIAN

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SOURCE = ROOT / 'firmware/original/R11C_1304/RT11C_1.00.17_251215.bin'
SHA = '2d0f480efde36a17bdd1896020fff2a4f2b3105da72077b1d0b9664a29aaf1c2'
BASE = 0x825fb0


def decode_map(raw):
    pos, globals_, stack = 0, {}, []
    totals, pages, fields = defaultdict(int), set(), []
    while pos < len(raw):
        at, prefix = pos, raw[pos]
        pos += 1
        assert prefix != 0xfe, 'unexpected long item in pinned maps'
        size = (0, 1, 2, 4)[prefix & 3]
        assert pos + size <= len(raw)
        kind, tag = (prefix >> 2) & 3, prefix >> 4
        value = int.from_bytes(raw[pos:pos + size], 'little')
        pos += size
        if kind == 1:
            if tag == 10:
                stack.append(dict(globals_))
            elif tag == 11:
                globals_ = stack.pop()
            else:
                globals_[tag] = value
                if tag == 0:
                    pages.add(value)
        if kind == 0 and tag in (8, 9, 11):
            report_id = globals_.get(8, 0)
            bits = globals_.get(7, 0) * globals_.get(9, 0)
            report_type = {8: 'input', 9: 'output', 11: 'feature'}[tag]
            totals[report_id, report_type] += bits
            fields.append(dict(offset=at, report_id=report_id,
                               type=report_type, usage_page=globals_.get(0),
                               bits=bits, flags=value))
    assert not stack
    return dict(pages=sorted(pages), fields=fields,
                reports=[dict(report_id=k[0], type=k[1], bits=v,
                              bytes_excluding_report_id=(v + 7) // 8)
                         for k, v in sorted(totals.items())])


def main():
    binary = SOURCE.read_bytes()
    assert hashlib.sha256(binary).hexdigest() == SHA

    def read(address, size):
        offset = address - BASE
        assert 0 <= offset and offset + size <= len(binary)
        return binary[offset:offset + size]

    def u32(address):
        return struct.unpack('<I', read(address, 4))[0]

    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_LITTLE_ENDIAN)
    def instruction(address):
        return next(md.disasm(read(address, 4), address))

    # Actual stock17 initialization/registration path, independent of old-ring maps.
    assert instruction(0x82d822).op_str == '#0x83a964'
    assert instruction(0x83a97e).op_str == '#0x83c008'
    assert u32(0x83a9c4) == 0x845b38  # registration attribute pointer
    assert u32(0x83a9bc) == 0x845e00  # callback load base, then +0x2c
    assert u32(0x845e2c) == 0x83a7a1  # actual read callback, Thumb
    assert u32(0x83a9b0) == 0x845a00  # ReportMap literal
    assert instruction(0x83a7b8).op_str == 'r0, #0xe'
    assert instruction(0x83a7ba).op_str == '#0x83a7f6'
    assert instruction(0x83a7fc).op_str == '#0x83a806'
    for address, expected in {0x83a7fa:'0228', 0x83a802:'9320',
                              0x83a808:'9330', 0x83a80c:'a320'}.items():
        assert read(address, 2).hex() == expected

    attrs = []
    for index in range(27):
        address = 0x845b38 + 28 * index
        record = read(address, 28)
        flags, uuid = struct.unpack_from('<HH', record)
        attrs.append(dict(index=index, address=hex(address), flags=hex(flags),
                          uuid=f'{uuid:04x}', inline_bytes=record[4:18].hex(),
                          value_length=struct.unpack_from('<H', record, 18)[0]))
    assert attrs[0]['uuid'] == '2800' and read(0x845b38 + 4, 2).hex() == '1218'
    assert attrs[14]['uuid'] == '2a4b'
    assert [a['index'] for a in attrs if a['uuid'] == '2a4d'] == [4, 8, 11, 24]
    refs = []
    for i, expected in ((6, (1, 1)), (9, (1, 2)), (12, (1, 3)), (26, (4, 1))):
        assert attrs[i]['uuid'] == '2908'
        ref = tuple(read(0x845b38 + 28 * i + 4, 2))
        assert ref == expected
        refs.append(dict(descriptor_index=i, value_index=i-1,
                         report_id=ref[0], report_type=ref[1]))
    # Input Report refs follow a CCCD, not the Report value itself.
    refs[0]['value_index'], refs[-1]['value_index'] = 4, 24
    assert [a['index'] for a in attrs if a['uuid'] == '2902'] == [5, 18, 25]
    assert attrs[17]['uuid'] == '2a33'  # Boot Mouse, no Boot Keyboard value
    assert not any(a['uuid'] in ('2a22', '2a32') for a in attrs)

    maps = []
    for address, size, selector, expected_main_bits in (
            (0x845a00, 0x93, 'selector != 2', 48),
            (0x845a93, 0xa3, 'selector == 2', 56)):
        raw = read(address, size)
        decoded = decode_map(raw)
        assert 7 not in decoded['pages']
        assert {(r['report_id'], r['type'], r['bits']) for r in decoded['reports']} == {
            (1, 'input', expected_main_bits), (4, 'input', 24)}
        maps.append(dict(address=hex(address), length=size, selector=selector,
                         sha256=hashlib.sha256(raw).hexdigest(), hex=raw.hex(), **decoded))

    evidence = dict(source=str(SOURCE.relative_to(ROOT)), sha256=SHA,
                    address_conversion='file offset = virtual address - 0x825fb0',
                    tool='Capstone plus bounded HID short-item parser; no decompiler/device calls',
                    attributes=attrs, report_references=refs, report_maps=maps,
                    stock17_existing_keyboard_reuse_qualified=False,
                    reason='Neither selected ReportMap contains Keyboard/Keypad Usage Page 0x07.',
                    stock12_live_report_map_verified=False,
                    production_changes=False, flash_ready=False)
    (HERE / 'hid-reuse-checks.json').write_text(json.dumps(evidence, indent=2) + '\n')
    lines = []
    for start, length in ((0x82d7f4, 0x36), (0x83a964, 0x44), (0x83a7a0, 0x72)):
        for insn in md.disasm(read(start, length), start):
            lines.append(f'{insn.address:08x} {insn.bytes.hex():8} {insn.mnemonic:7} {insn.op_str}')
    (HERE / 'current-stock17-sites.txt').write_text('\n'.join(lines) + '\n')
    print('PASS: pinned current stock17 registration/read branches, 27 attributes, '
          '4 Report References and both ReportMaps; no Usage Page 07 keyboard.')


if __name__ == '__main__':
    main()
