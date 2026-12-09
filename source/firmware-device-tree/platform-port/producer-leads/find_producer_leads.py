#!/usr/bin/env python3
"""Bounded offline SDK/code-capture leads; never use historical bytes as bindings."""
import hashlib
import json
from pathlib import Path
import re
import struct

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_LITTLE_ENDIAN

HERE = Path(__file__).resolve().parent
RING = Path('/home/bako/ring')
CAPTURES = RING / 'analysis/r11c-1304-stock/stock-code-probe'
OLD = RING / 'analysis/hid-project/rom-probe'
SDK = Path('/tmp/orbit-r11c-sdk-reference/vendor/realtek/BEE3_SDK_V1.4.1/sdk')
CS = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_LITTLE_ENDIAN)
INITIALIZER = bytes.fromhex('01220178114301700020')


def occurrences(data, needle):
    result, offset = [], 0
    while True:
        offset = data.find(needle, offset)
        if offset < 0:
            return result
        result.append(offset)
        offset += 1


def disassemble(data, address):
    return [f'{i.address:08x}: {i.bytes.hex():8} {i.mnemonic} {i.op_str}'
            for i in CS.disasm(data, address)]


def main():
    current = (CAPTURES / 'fifth-00816350.sample').read_bytes()
    assert current[0xa0:0xaa] == INITIALIZER
    # This is an exact current-target call, not a translated SDK address.
    call = list(CS.disasm(current[0xaa:0xae], 0x8163fa))[0]
    assert call.mnemonic == 'bl' and call.op_str == '#0x816154'
    old_code, excluded_ram, old_literal_hits = [], 0, []
    globals_ = [0x207454, 0x207455, 0x20775c, 0x207768]
    for path in sorted(OLD.glob('*.bin')):
        match = re.fullmatch(r'([0-9a-fA-F]{6,8})-(\d+)\.bin', path.name)
        if not match:
            continue
        base = int(match[1], 16)
        if not (base < 0x200000 or 0x800000 <= base < 0x900000):
            excluded_ram += 1
            continue
        data = path.read_bytes()
        old_code.append({'name': path.name, 'bytes': len(data),
                         'sha256': hashlib.sha256(data).hexdigest()})
        for value in globals_:
            for offset in occurrences(data, struct.pack('<I', value)):
                old_literal_hits.append({'file': path.name, 'address': hex(base+offset),
                                         'literal': hex(value)})

    sdk_images, excerpts = [], []
    for path in sorted((SDK / 'bin/upperstack_img').glob('*/*.bin')):
        data = path.read_bytes()
        initializers = occurrences(data, INITIALIZER)
        assert len(initializers) == 1
        at = initializers[0]
        # The base is a provenance hypothesis corroborated by the SDK's log
        # calls targeting primary ROM symbol 0x5aa8. It is not a current mapping.
        bias = 0x80de00
        init_call = list(CS.disasm(data[at+10:at+14], bias+at+10))[0]
        assert init_call.mnemonic == 'bl'
        state_entry = int(init_call.op_str[1:], 16)
        b0_candidates = []
        for pos in range(0, len(data)-8, 2):
            if data[pos:pos+4] != bytes.fromhex('b0209047'):
                continue
            # The actual callback pattern is MOVS r0,#B0; BLX r2, not an
            # isolated B0 byte that could be data.
            b0_candidates.append(pos)
        assert len(b0_candidates) == 1
        b0 = b0_candidates[0]
        record = {'image': str(path), 'bytes': len(data),
                  'sha256': hashlib.sha256(data).hexdigest(),
                  'sdk_va_bias_hypothesis': hex(bias),
                  'unique_initializer_offset': hex(at),
                  'initializer_call_target_sdk_only': hex(state_entry),
                  'b0_callback_offset': hex(b0),
                  'b0_callback_va_sdk_only': hex(bias+b0),
                  'literal_hits': {hex(v): [hex(x) for x in occurrences(data, struct.pack('<I', v))]
                                   for v in globals_},
                  'binding_evidence': False}
        sdk_images.append(record)
        excerpts.append(path.parent.name + ': SDK-only initializer')
        excerpts += disassemble(data[at-4:at+18], bias+at-4)
        excerpts.append(path.parent.name + ': SDK-only B0 callback branch')
        excerpts += disassemble(data[b0-22:b0+30], bias+b0-22)

    a0 = next(x for x in sdk_images if '/upperstack_a_0/' in x['image'])
    data = Path(a0['image']).read_bytes()
    # Check the SDK state path reaches its constructor and then the B0 emitter.
    assert list(CS.disasm(data[0x6d2a:0x6d2e], 0x814b2a))[0].op_str == '#0x814b40'
    assert list(CS.disasm(data[0x6d6c:0x6d70], 0x814b6c))[0].op_str == '#0x814bac'
    assert data[0x105e8:0x105f4] == bytes.fromhex('0149c8707047000054742000')
    # Explicitly record real differences: SDK mode byte207457/callback207788,
    # versus current measured mode207455/callback207768.
    assert struct.unpack_from('<I', data, 0x6e18)[0] == 0x207457
    assert struct.unpack_from('<I', data, 0x6e2c)[0] == 0x207788
    excerpts.append('a_0 SDK-only state constructor -> B0-capable emitter')
    excerpts += disassemble(data[0x6cd4:0x6e34], 0x814ad4)
    (HERE / 'sdk-producer-excerpts.txt').write_text('\n'.join(excerpts)+'\n')
    report = {
        'scope': 'Existing code captures and three primary SDK images only. RAM captures excluded. No helper plan, app, controller, or firmware image changed.',
        'current_exact_call': {'source': 'stock-code-probe/fifth-00816350.sample',
                               'source_sha256': hashlib.sha256(current).hexdigest(),
                               'caller': '0x8163fa', 'target': '0x816154',
                               'meaning': 'Current state-bit initializer calls this exact target with r0=0.',
                               'instructions': disassemble(current[0x9c:0xb4], 0x8163ec)},
        'old_code_files_scanned': old_code,
        'old_ram_files_excluded': excluded_ram,
        'old_mode_callback_literal_hits': old_literal_hits,
        'sdk_images': sdk_images,
        'lead': {
            'evidence': 'All three SDK variants have one matching state-bit initializer sequence. Each calls a state constructor in the same local module as its B0-capable emitter. In a_0 the verified SDK-only chain is 814d70 ->814ad4 ->814b40 ->814bac, with B0 BLX at814c12.',
            'current_anchor': 'Exact current BL8163fa->816154 is independently captured; reading that target follows an actual current call edge rather than a guessed SDK address.',
            'layout_warning': 'SDK a_0 mode byte is207457 and callback word207788; current measured locations are207455 and207768. No fixed VA offset or SDK instruction body may be adopted as current proof.',
            'justified_fresh_code_ranges': [{'address':'0x816154','bytes':256},
                                            {'address':'0x816254','bytes':256}],
            'why_two_ranges': 'A contiguous512-byte neighborhood anchored at the exact current state-update target can expose the state constructor, its real emitter BL, the nearby emitter body and literal pool. SDK layout predicts proximity only; the second range provides bounded headroom for layout differences.',
            'producer_identified_on_current_target': False,
            'epoch_ordering_proven': False,
            'stop_condition': 'No further offline branches or hardware reads in this chunk; preserve all bindings as unbound.'},
        'hardware_bindings_enabled': False, 'flash_ready': False}
    (HERE / 'producer-leads.json').write_text(json.dumps(report, indent=2)+'\n')
    print(f'Checked {len(old_code)} old code captures, excluded {excluded_ram} RAM captures, and compared three SDK variants.')
    print('Justified next region: current BL target816154, two contiguous256-byte code ranges; no producer/generation binding proven.')


if __name__ == '__main__':
    main()
