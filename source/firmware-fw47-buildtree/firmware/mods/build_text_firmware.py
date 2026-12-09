"""Build exact-stock R12 text candidate and independently verified stock recovery.

This does not contact a device. The candidate still needs hardware validation.
"""
import hashlib
import json
import struct
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
STOCK = ROOT / 'firmware/original/RT11CR_1.00.09_260424.bin'
OBJECT = Path(__file__).with_name('text_handler.o')
STOCK_SHA = '3f27c47d5ab829ad768e4f4dcfb2aa5153f36dcbb1e3defd721520920ce5a3fb'
RECOVERY_SHA = '9dc4e06d1c55645e54339d62b2db3142a5448c28ccf00eae876758c3e568ed31'
BIAS = 0x825fb0
HOOK = 0x82c6d8


def crc16(data):
    value = 0
    for byte in data:
        value ^= byte
        for _ in range(8):
            value = (value >> 1) ^ (0xa001 if value & 1 else 0)
    return value


def link_payload(raw, address):
    # Only this compiler object's three immutable sections and ABS32 relocations are supported.
    if raw[:7] != b'\x7fELF\x01\x01\x01':
        raise ValueError('Expected ELF32 little-endian object')
    header = struct.unpack_from('<16sHHIIIIIHHHHHH', raw)
    if header[1:3] != (1, 40) or header[11] != 40:
        raise ValueError('Expected ARM relocatable object with standard section headers')
    table, count, names_index = header[6], header[12], header[13]
    if table + count * 40 > len(raw) or names_index >= count:
        raise ValueError('Invalid ELF section table')
    sections = [struct.unpack_from('<IIIIIIIIII', raw, table + i * 40) for i in range(count)]
    names_header = sections[names_index]
    strings = raw[names_header[4]:names_header[4] + names_header[5]]
    names = [strings[h[0]:].split(b'\0', 1)[0].decode('ascii') for h in sections]
    selected = [names.index(n) for n in ('.text', '.rodata.cst16', '.rodata')]
    for i, h in enumerate(sections):
        if h[2] & 2 and h[5] and i not in selected and names[i] != '.ARM.exidx':
            raise ValueError('Unexpected allocated section: ' + names[i])
    offsets = {}
    payload = bytearray()
    for i in selected:
        h = sections[i]
        if h[1] != 1 or h[2] & 1 or h[4] + h[5] > len(raw):
            raise ValueError('Unexpected section type, writable data, or truncated bytes')
        align = h[8] or 1
        if align & (align - 1) or align > 16:
            raise ValueError('Unsupported section alignment')
        while (address + len(payload)) % align:
            payload.append(0)
        offsets[i] = len(payload)
        payload.extend(raw[h[4]:h[4] + h[5]])
    sym_index = names.index('.symtab')
    sym_header = sections[sym_index]
    if sym_header[9] != 16 or sym_header[5] % 16:
        raise ValueError('Unsupported symbol table')
    symbols = [struct.unpack_from('<IIIBBH', raw, sym_header[4] + i) for i in range(0, sym_header[5], 16)]
    sym_strings_header = sections[sym_header[6]]
    sym_strings = raw[sym_strings_header[4]:sym_strings_header[4] + sym_strings_header[5]]
    entry = None
    for name, value, size, info, other, section in symbols:
        text = sym_strings[name:].split(b'\0', 1)[0]
        if section == 0 and name:
            raise ValueError('Undefined symbol: ' + text.decode('ascii'))
        if text == b'qring_text_handler':
            entry = address + offsets[section] + value
    if entry is None or not entry & 1:
        raise ValueError('Missing Thumb entry')
    relocations = []
    for i, h in enumerate(sections):
        if h[1] not in (9, 4) or h[7] not in offsets:
            continue
        if h[1] != 9 or h[9] != 8 or h[6] != sym_index or h[5] % 8:
            raise ValueError('Unsupported relocation table')
        for at in range(h[4], h[4] + h[5], 8):
            rel_offset, rel_info = struct.unpack_from('<II', raw, at)
            kind, sym = rel_info & 255, rel_info >> 8
            if kind != 2 or sym >= len(symbols):
                raise ValueError('Only local R_ARM_ABS32 relocations are supported')
            symbol = symbols[sym]
            if symbol[5] not in offsets or rel_offset + 4 > sections[h[7]][5]:
                raise ValueError('Relocation outside payload')
            where = offsets[h[7]] + rel_offset
            addend = struct.unpack_from('<I', payload, where)[0]
            value = address + offsets[symbol[5]] + symbol[1] + addend
            if not address <= value < address + len(payload):
                raise ValueError('Relocated pointer outside payload')
            struct.pack_into('<I', payload, where, value)
            relocations.append({'offset': where, 'value': value})
    if len(relocations) != 2:
        raise ValueError('Compiler object changed; expected exactly two relocations')
    while len(payload) % 4:
        payload.append(0)
    return payload, entry, relocations


def branch_link(source, destination):
    delta = (destination & ~1) - (source + 4)
    if delta & 1 or not -(1 << 24) <= delta < (1 << 24):
        raise ValueError('Thumb BL target out of range')
    sign, i1, i2 = (delta >> 24) & 1, (delta >> 23) & 1, (delta >> 22) & 1
    j1, j2 = 1 ^ i1 ^ sign, 1 ^ i2 ^ sign
    return struct.pack('<HH', 0xf000 | sign << 10 | (delta >> 12) & 0x3ff,
                       0xd000 | j1 << 13 | j2 << 11 | (delta >> 1) & 0x7ff)


def metadata(data, version, counter):
    old = b'1.00.09'
    positions = [i for i in range(len(data)) if data.startswith(old, i)]
    if len(positions) != 4 or len(version) != len(old):
        raise ValueError('Unexpected version strings')
    for i in positions:
        data[i:i + len(old)] = version
    if struct.unpack_from('<I', data, 0xb0)[0] != 0x1041 or struct.unpack_from('<H', data, 0x52)[0] != 0x0981:
        raise ValueError('Unexpected stock image metadata')
    struct.pack_into('<I', data, 0xb0, counter)
    struct.pack_into('<H', data, 0x52, 0x0901)
    struct.pack_into('<I', data, 0x58, len(data) - 0x450)
    for offset in (4, 8):
        struct.pack_into('<I', data, offset, len(data) - 0x50)
    struct.pack_into('<H', data, 0x56, crc16(data[0x450:]))
    struct.pack_into('<I', data, 0xc, sum(data[0x50:]) & 0xffffffff)
    assert struct.unpack_from('<I', data, 0x58)[0] == len(data) - 0x450
    assert struct.unpack_from('<H', data, 0x56)[0] == crc16(data[0x450:])
    assert struct.unpack_from('<I', data, 0xc)[0] == sum(data[0x50:]) & 0xffffffff
    return data


def main():
    from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
    original = STOCK.read_bytes()
    if hashlib.sha256(original).hexdigest() != STOCK_SHA:
        raise ValueError('Unsupported original firmware')
    assert crc16(b'123456789') == 0xbb3d
    disassembler = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    hook_offset = HOOK - BIAS
    old_hook = original[hook_offset:hook_offset + 4]
    instruction = list(disassembler.disasm(old_hook, HOOK))
    assert len(instruction) == 1 and instruction[0].mnemonic == 'bl' and instruction[0].op_str == '#0x82a0f8'
    start = (len(original) + 3) & ~3
    load_address = BIAS + start
    payload, entry, relocations = link_payload(OBJECT.read_bytes(), load_address)
    patched = bytearray(original)
    patched.extend(bytes(start - len(patched)))
    patched.extend(payload)
    old_end, new_end = BIAS + len(original), BIAS + len(patched)
    if (old_end - 1) // 4096 != (new_end - 1) // 4096:
        raise ValueError('Payload would require an additional flash sector')
    new_hook = branch_link(HOOK, entry)
    decoded = list(disassembler.disasm(new_hook, HOOK))
    assert len(decoded) == 1 and decoded[0].mnemonic == 'bl' and int(decoded[0].op_str.lstrip('#'), 16) == entry & ~1
    patched[hook_offset:hook_offset + 4] = new_hook
    assert len(patched) % 4 == 0
    patched = metadata(patched, b'1.01.01', 0x60041)
    recovery = metadata(bytearray(original), b'1.01.02', 0x61041)
    if hashlib.sha256(recovery).hexdigest() != RECOVERY_SHA:
        raise ValueError('Recovery does not match the independently documented image hash')
    # Existing payload bytes may change only at the one hook and the three embedded version strings.
    allowed = set(range(hook_offset, hook_offset + 4))
    for at in range(0x450, len(original)):
        if original.startswith(b'1.00.09', at):
            allowed.update(range(at, at + 7))
    assert all(a == b or i in allowed for i, (a, b) in enumerate(zip(original[0x450:], patched[0x450:]), start=0x450))
    out = ROOT / 'firmware/candidates'
    out.mkdir(exist_ok=True)
    candidate_path = out / 'RT11CR_1.01.01_text-candidate.bin'
    recovery_path = out / 'RT11CR_1.01.02_stock-recovery.bin'
    candidate_path.write_bytes(patched)
    recovery_path.write_bytes(recovery)
    (out / 'text-payload.bin').write_bytes(payload)
    report = {'stock_sha256': STOCK_SHA, 'candidate': {'path': str(candidate_path), 'sha256': hashlib.sha256(patched).hexdigest(), 'bytes': len(patched), 'hardware_validated': False}, 'recovery': {'path': str(recovery_path), 'sha256': RECOVERY_SHA, 'matches_public_reference': True}, 'hook': {'address': HOOK, 'original_bytes': old_hook.hex(), 'patched_bytes': new_hook.hex(), 'target_entry': entry}, 'payload': {'load_address': load_address, 'size': len(payload), 'relocations': relocations}, 'flash_sector': {'original_last': (old_end - 1) // 4096, 'candidate_last': (new_end - 1) // 4096, 'no_extra_sector': True}, 'flashed': False, 'limitations': ['Five bytes from first message packet only; no scrolling or full Unicode', 'Segment glyphs/display wake not visually verified', 'OTA integration/hardware validation not performed']}
    (out / 'build-report.json').write_text(json.dumps(report, indent=2) + '\n')
    assert hashlib.sha256(STOCK.read_bytes()).hexdigest() == STOCK_SHA
    print(json.dumps(report, indent=2))


if __name__ == '__main__':
    main()
