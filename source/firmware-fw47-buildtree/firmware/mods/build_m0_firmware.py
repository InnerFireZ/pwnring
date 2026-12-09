"""Correct the rejected M4 build for RTL8762E's Cortex-M0+; offline only."""
import hashlib
import json
from pathlib import Path
import re
import subprocess

from build_text_firmware import ROOT, STOCK, STOCK_SHA, BIAS, HOOK, link_payload, branch_link, metadata

OBJECT = Path(__file__).with_name('text_handler_m0.o')


def check_cpu(path, payload, address):
    attrs = subprocess.run(['readelf', '-A', str(path)], check=True, capture_output=True, text=True).stdout
    if not re.search(r'Tag_CPU_arch:\s+v6S-M\b', attrs) or not re.search(r'Tag_THUMB_ISA_use:\s+Thumb-1\b', attrs):
        raise ValueError('Require ARMv6-M/Thumb-1; the previous M4 build faults at handler entry')
    symbols = subprocess.run(['readelf', '-s', str(path)], check=True, capture_output=True, text=True).stdout
    mappings = [(int(m[1], 16), m[2]) for m in re.finditer(r'^\s*\d+:\s+([0-9a-f]+)\s+\d+\s+NOTYPE\s+LOCAL\s+DEFAULT\s+\d+\s+\$(t|d)\s*$', symbols, re.M)]
    if len(mappings) != 2 or mappings[0] != (0, 't') or mappings[1][1] != 'd':
        raise ValueError('Unexpected code/data mapping; re-review compiler output')
    code_size = mappings[1][0]
    from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
    instructions = list(Cs(CS_ARCH_ARM, CS_MODE_THUMB).disasm(payload[:code_size], address))
    if sum(i.size for i in instructions) != code_size:
        raise ValueError('Incomplete instruction decode')
    for i in instructions:
        if (i.size == 4 and i.mnemonic != 'bl') or i.mnemonic.startswith('it') or i.mnemonic in ('cbz', 'cbnz'):
            raise ValueError(f'Unsupported M0 instruction at {i.address:#x}: {i.mnemonic} {i.op_str}')
    return {'attributes': attrs, 'code_bytes': code_size, 'instructions_checked': len(instructions), 'unsupported_instructions': 0}


def main():
    original = STOCK.read_bytes()
    assert hashlib.sha256(original).hexdigest() == STOCK_SHA
    address = BIAS + len(original)
    assert address % 4 == 0
    payload, entry, relocations = link_payload(OBJECT.read_bytes(), address)
    cpu = check_cpu(OBJECT, payload, address)
    try:
        check_cpu(Path(__file__).with_name('text_handler.o'), payload, address)
    except ValueError as error:
        assert 'ARMv6-M' in str(error)
    else:
        raise AssertionError('The rejected M4 object passed the CPU gate')
    hook_offset = HOOK - BIAS
    assert original[hook_offset:hook_offset + 4] == bytes.fromhex('fdf70efd')
    patched = bytearray(original) + payload
    patched[hook_offset:hook_offset + 4] = branch_link(HOOK, entry)
    assert (BIAS + len(original) - 1) // 4096 == (BIAS + len(patched) - 1) // 4096
    candidate = metadata(patched, b'1.01.03', 0x62041)
    recovery = metadata(bytearray(original), b'1.01.04', 0x63041)
    version_offsets = [i for i in range(0x450, len(original)) if original.startswith(b'1.00.09', i)]
    allowed = {i for start in version_offsets for i in range(start, start + 7)}
    assert all(a == b or i in allowed for i, (a, b) in enumerate(zip(original, recovery)) if i >= 0x450)
    allowed.update(range(hook_offset, hook_offset + 4))
    assert all(a == b or i in allowed for i, (a, b) in enumerate(zip(original, candidate)) if i >= 0x450)
    from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
    decoded = list(Cs(CS_ARCH_ARM, CS_MODE_THUMB).disasm(candidate[hook_offset:hook_offset + 4], HOOK))
    assert len(decoded) == 1 and decoded[0].mnemonic == 'bl' and int(decoded[0].op_str[1:], 16) == (entry & ~1)
    out = ROOT / 'firmware/candidates'
    report = {'source_object_sha256': hashlib.sha256(OBJECT.read_bytes()).hexdigest(), 'cpu': cpu, 'payload': {'address': address, 'entry': entry, 'bytes': len(payload), 'relocations': relocations}, 'hook': {'address': HOOK, 'bytes': candidate[hook_offset:hook_offset + 4].hex()}, 'images': {}, 'hardware_tested': False}
    for name, data in [('RT11CR_1.01.03_text-m0-candidate.bin', candidate), ('RT11CR_1.01.04_stock-recovery.bin', recovery)]:
        path = out / name
        if path.exists() and path.read_bytes() != data:
            raise ValueError('Refusing to replace a different existing candidate: ' + name)
        path.write_bytes(data)
        report['images'][name] = {'sha256': hashlib.sha256(data).hexdigest(), 'bytes': len(data)}
    (out / 'm0-build-report.json').write_text(json.dumps(report, indent=2) + '\n')
    assert hashlib.sha256(STOCK.read_bytes()).hexdigest() == STOCK_SHA
    print(json.dumps(report, indent=2))


if __name__ == '__main__':
    main()
