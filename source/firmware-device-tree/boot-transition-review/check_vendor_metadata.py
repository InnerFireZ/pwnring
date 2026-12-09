#!/usr/bin/env python3
"""One bounded source-only check; never imports packer or touches a device."""
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SDK = Path('/tmp/orbit-r11c-sdk-reference/vendor/realtek/BEE3_SDK_V1.4.1/sdk')
ORIGINAL = ROOT / 'firmware/original/R11C_1304'
PINS = {
    'RT11C_1.00.12_250610.bin': 'cb9cc77ff9db034d36f302bb6b85617d36970455e6e7a7b3200917d4520e968a',
    'RT11C_1.00.17_251215.bin': '2d0f480efde36a17bdd1896020fff2a4f2b3105da72077b1d0b9664a29aaf1c2',
}


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def inspect(raw):
    # Offsets below are checked against actual vendor C types on M0+ first.
    ic, secure, control, image_id, crc16, payload = struct.unpack_from('<BBHHHI', raw, 0x50)
    assert (ic, secure, control, image_id, crc16) == (12, 0, 0x0981, 0x2793, 0)
    assert len(raw) == 0x50 + 1024 + payload
    bases = struct.unpack_from('<IIII', raw, 0x6c)
    assert bases == (0x826400, 0x826400, 0, 0x826000)
    version, commit = struct.unpack_from('<II', raw, 0xb0)
    parts = [version & 15, (version >> 4) & 255,
             (version >> 12) & 32767, version >> 27]
    assert parts == [1, 4, 1, 0]
    assert commit == 0x1201a39e and raw[0xb8:0xc0] == b'sdk#####'
    return dict(bytes=len(raw), payload_bytes=payload, image_id=hex(image_id),
                control=hex(control), executable_base=hex(bases[0]),
                load_base=hex(bases[1]), load_bytes=bases[2], image_base=hex(bases[3]),
                uuid=raw[0x5c:0x6c].hex(), sdk_version=parts,
                sdk_commit=hex(commit), customer=raw[0xb8:0xc0].decode())


def main():
    command = ['/usr/bin/clang', '--target=arm-none-eabi', '-mcpu=cortex-m0plus',
               '-mthumb', '-std=c11', '-fsyntax-only', '-Werror',
               '-I' + str(SDK / 'inc/platform'), str(HERE / 'vendor_layout_check.c')]
    subprocess.run(command, check=True, capture_output=True, text=True)
    images = {}
    raw_images = []
    for name, sha in PINS.items():
        path = ORIGINAL / name
        assert digest(path) == sha, 'original pin differs: ' + name
        raw = path.read_bytes()
        raw_images.append(raw)
        images[name] = dict(sha256=sha, **inspect(raw))
    assert images[next(iter(PINS))]['uuid'] == images[list(PINS)[1]]['uuid']
    uuid_header = SDK / 'inc/platform/rom_uuid.h'
    uuid_define = re.search(r'^#define DEFINE_rom_uuid\s+\{([^}]+)\}',
                            uuid_header.read_text(), re.M)
    assert uuid_define is not None
    vendor_uuid = bytes(int(item.strip(), 0) for item in uuid_define[1].split(','))
    assert len(vendor_uuid) == 16
    assert all(bytes.fromhex(info['uuid']) == vendor_uuid for info in images.values())
    # Ensure this check discriminates metadata/length mismatches, rather than
    # merely accepting any package bearing a human-readable release string.
    rejected = []
    for label, offset in [('different_sdk_version', 0xb0),
                          ('different_sdk_commit', 0xb4),
                          ('different_customer', 0xb8),
                          ('different_image_identity', 0x54)]:
        bad = bytearray(raw_images[0])
        bad[offset] ^= 1
        try:
            inspect(bad)
        except AssertionError:
            rejected.append(label)
        else:
            raise AssertionError('mutation was accepted: ' + label)
    try:
        inspect(raw_images[0][:-1])
    except AssertionError:
        rejected.append('truncated_payload')
    else:
        raise AssertionError('truncated payload accepted')
    inputs = [HERE / 'vendor_layout_check.c', Path(__file__),
              SDK / 'inc/platform/patch_header_check.h', SDK / 'inc/platform/version.h',
              SDK / 'inc/platform/rtl876x_ic_type.h', uuid_header,
              SDK / 'src/mcu/rtl876x/system_rtl876x.c',
              SDK / 'board/evb/silent_ota/flash_map.h',
              SDK / 'src/platform/dfu_flash.c', SDK / 'inc/app/dfu_api.h',
              SDK / 'src/app/silent_ota/silent_ota_application.c',
              SDK / 'doc/EN/RTL8762E OTA User Guide EN.pdf']
    receipt = dict(check='vendor-header-source-metadata-only', command=command,
                   images=images, vendor_declared_rom_uuid=vendor_uuid.hex(), rejected=rejected,
                   source_hashes={str(p): digest(p) for p in inputs},
                   conclusion='same vendor layout and SDK build record; target transition NOT qualified',
                   device_calls=0, firmware_artifacts_written=0, flash_ready=False)
    (HERE / 'vendor-metadata-checks.json').write_text(json.dumps(receipt, indent=2) + '\n')
    print('PASS real vendor M0+ layout compile; 2 pinned originals; 5 metadata/length rejects; transition remains unqualified')


if __name__ == '__main__':
    main()
