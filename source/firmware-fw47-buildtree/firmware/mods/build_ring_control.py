"""Offline, exact-stock M0+ exclusive-button candidate 109 and stock recovery 110."""
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess
import tempfile

from build_text_firmware import ROOT, STOCK, STOCK_SHA, BIAS, branch_link, metadata, crc16

SOURCE = Path(__file__).with_name('ring_control.c')
OBJECT = SOURCE.with_suffix('.o')
HOOKS = [(0x82c6d8, 'fdf70efd', 'qring_text_handler'),
         (0x83b5f0, 'fff753fe', 'qring_button_single'),
         (0x83b5d4, 'fdf7ecfa', 'qring_button_hold'),
         (0x82ccd8, '01f098f9', 'qring_disconnected')]


def unpack_object(raw, address):
    if raw[:7] != b'\x7fELF\x01\x01\x01':
        raise ValueError('Expected ELF32 little endian')
    header = struct.unpack_from('<16sHHIIIIIHHHHHH', raw)
    if header[1:3] != (1, 40) or header[11] != 40:
        raise ValueError('Expected ARM relocatable object')
    table, count, names_index = header[6], header[12], header[13]
    if table + count * 40 > len(raw) or names_index >= count:
        raise ValueError('Invalid section table')
    sections = [struct.unpack_from('<IIIIIIIIII', raw, table + i*40) for i in range(count)]
    def contents(i):
        h = sections[i]
        if h[4] + h[5] > len(raw):
            raise ValueError('Truncated section')
        return raw[h[4]:h[4]+h[5]]
    names_data = contents(names_index)
    names = [names_data[h[0]:].split(b'\0',1)[0].decode('ascii') for h in sections]
    offsets, payload = {}, bytearray()
    for i in [names.index(n) for n in ('.text', '.rodata.cst16', '.rodata')]:
        h = sections[i]
        if h[1] != 1 or h[2] & 1:
            raise ValueError('Only immutable PROGBITS permitted')
        align = h[8] or 1
        if align & (align-1) or align > 16:
            raise ValueError('Unsupported alignment')
        while (address + len(payload)) % align:
            payload.append(0)
        offsets[i] = len(payload)
        payload.extend(contents(i))
    for i,h in enumerate(sections):
        if h[2] & 2 and h[5] and i not in offsets and names[i] != '.ARM.exidx':
            raise ValueError('Unexpected allocated section: '+names[i])
    sym_index = names.index('.symtab')
    h = sections[sym_index]
    if h[9] != 16 or h[5] % 16:
        raise ValueError('Unsupported symbol table')
    strings = contents(h[6])
    symbols = [struct.unpack_from('<IIIBBH', contents(sym_index), i) for i in range(0,h[5],16)]
    entries, mappings = {}, []
    for name,value,size,info,other,section in symbols:
        name = strings[name:].split(b'\0',1)[0].decode('ascii')
        if section == 0 and name:
            raise ValueError('Undefined symbol: '+name)
        if name in [x[2] for x in HOOKS]:
            if section not in offsets or not value & 1:
                raise ValueError('Hook must be a local Thumb function')
            entries[name] = address + offsets[section] + value
        if name in ('$t','$d'):
            if section != names.index('.text'):
                raise ValueError('Unexpected code section')
            mappings.append((value, name))
    if len(entries) != len(HOOKS):
        raise ValueError('Missing hook entries')
    relocations = []
    for h in sections:
        if h[1] not in (9,4) or h[7] not in offsets:
            continue
        if h[1] != 9 or h[9] != 8 or h[6] != sym_index or h[5] % 8:
            raise ValueError('Unexpected relocation table')
        for at in range(h[4],h[4]+h[5],8):
            rel_offset,rel_info = struct.unpack_from('<II',raw,at)
            kind,sym = rel_info & 255, rel_info >> 8
            if kind != 2 or sym >= len(symbols):
                raise ValueError('Only local ABS32 relocations supported')
            target = symbols[sym]
            if target[5] not in offsets or rel_offset+4 > sections[h[7]][5]:
                raise ValueError('Relocation outside payload')
            where = offsets[h[7]] + rel_offset
            value = address + offsets[target[5]] + target[1] + struct.unpack_from('<I',payload,where)[0]
            if not address <= value < address+len(payload):
                raise ValueError('Pointer outside payload')
            struct.pack_into('<I',payload,where,value)
            relocations.append({'offset':where,'value':value})
    if len(relocations) != 3:
        raise ValueError('Compiler changed: expected three ABS32 relocations')
    while len(payload) % 4:
        payload.append(0)
    return payload,entries,relocations,sorted(mappings),sections[names.index('.text')][5]


def check_cpu(payload, address, mappings, text_size):
    attributes = subprocess.run(['readelf','-A',str(OBJECT)],check=True,capture_output=True,text=True).stdout
    if not re.search(r'Tag_CPU_arch:\s+v6S-M\b',attributes) or not re.search(r'Tag_THUMB_ISA_use:\s+Thumb-1\b',attributes):
        raise ValueError('Require ARMv6-M/Thumb-1')
    if not mappings or mappings[0] != (0,'$t'):
        raise ValueError('Missing entry code mapping')
    from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
    md = Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    checked, ranges = 0, []
    for i,(start,kind) in enumerate(mappings):
        end = mappings[i+1][0] if i+1 < len(mappings) else text_size
        if not 0 <= start < end <= text_size:
            raise ValueError('Invalid code/data mapping')
        if kind != '$t':
            continue
        instructions = list(md.disasm(payload[start:end],address+start))
        if sum(x.size for x in instructions) != end-start:
            raise ValueError('Incomplete instruction decode')
        for x in instructions:
            if (x.size == 4 and x.mnemonic != 'bl') or x.mnemonic.startswith('it') or x.mnemonic in ('cbz','cbnz'):
                raise ValueError(f'Unsupported M0 instruction: {x.address:#x} {x.mnemonic}')
            if x.mnemonic == 'bl' and not address <= int(x.op_str[1:],16) < address+text_size:
                raise ValueError('Unexpected direct call outside local payload')
        checked += len(instructions)
        ranges.append({'start':address+start,'end_exclusive':address+end})
    return {'attributes':attributes,'instructions_checked':checked,'code_ranges':ranges,'unsupported_instructions':0}


def main():
    original = STOCK.read_bytes()
    assert hashlib.sha256(original).hexdigest() == STOCK_SHA
    flags = ['-Wall','-Wextra','-Werror']
    old_source = SOURCE.with_name('text_handler.c').read_text()
    old_glyph = old_source[old_source.index('static uint8_t glyph'):old_source.index('#ifdef TEXT_HANDLER_TEST')].replace('glyph(', 'old_glyph(')
    with tempfile.TemporaryDirectory(prefix='qring-control-check-') as directory:
        check = Path(directory)/'check.c'
        check.write_text('#define RING_CONTROL_TEST\n#define main internal_selftest\n#include '+json.dumps(str(SOURCE))+'\n#undef main\n'+old_glyph+'\nint main(void) { for (unsigned c=0; c<256; ++c) assert(glyph(c)==old_glyph(c)); return internal_selftest(); }\n')
        test = Path(directory)/'selftest'
        subprocess.run(['clang',*flags,str(check),'-o',str(test)],check=True)
        tests = subprocess.run([str(test)],check=True,capture_output=True,text=True).stdout.strip()
    subprocess.run(['clang','--target=arm-none-eabi','-mcpu=cortex-m0plus','-mthumb','-mfloat-abi=soft','-mfpu=none','-Oz','-ffreestanding','-fno-builtin','-fno-stack-protector','-fno-jump-tables',*flags,'-c',str(SOURCE),'-o',str(OBJECT)],check=True)
    address = BIAS + len(original)
    payload,entries,relocations,mappings,text_size = unpack_object(OBJECT.read_bytes(),address)
    cpu = check_cpu(payload,address,mappings,text_size)
    if (address+len(payload)-1)//4096 != (address-1)//4096:
        raise ValueError(f'Payload {len(payload)} exceeds original-sector budget {4096-address%4096}')
    patched = bytearray(original) + payload
    from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
    md = Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    hooks = []
    for site,old,name in HOOKS:
        offset = site-BIAS
        assert original[offset:offset+4] == bytes.fromhex(old)
        branch = branch_link(site,entries[name])
        decoded = list(md.disasm(branch,site))
        assert len(decoded)==1 and decoded[0].mnemonic=='bl' and int(decoded[0].op_str[1:],16)==entries[name]&~1
        patched[offset:offset+4] = branch
        hooks.append({'address':site,'file_offset':offset,'original':old,'patched':branch.hex(),'target':entries[name],'symbol':name})
    assert original[0x82e00c-BIAS:0x82e00e-BIAS] == bytes.fromhex('7047')
    candidate = metadata(patched,b'1.01.09',0x68041)
    recovery = metadata(bytearray(original),b'1.01.10',0x69041)
    versions = {i for p in range(0x450,len(original)) if original.startswith(b'1.00.09',p) for i in range(p,p+7)}
    permitted = versions | {i for h in hooks for i in range(h['file_offset'],h['file_offset']+4)}
    for data,allowed in [(candidate,permitted),(recovery,versions)]:
        assert all(a==b or i in allowed for i,(a,b) in enumerate(zip(original,data)) if i>=0x450)
        assert struct.unpack_from('<H',data,0x56)[0]==crc16(data[0x450:])
        assert struct.unpack_from('<I',data,0xc)[0]==sum(data[0x50:])&0xffffffff
    report = {'stock_sha256':STOCK_SHA,'source_sha256':hashlib.sha256(SOURCE.read_bytes()).hexdigest(),'object_sha256':hashlib.sha256(OBJECT.read_bytes()).hexdigest(),'payload':{'address':address,'bytes':len(payload),'budget':4096-address%4096,'entries':entries,'relocations':relocations,'writable_sections':False,'reused_stock_bss_word':0x209e84},'hooks':hooks,'cpu':cpu,'tests':tests,'glyph_compatibility':'All 256 byte values match existing text_handler.c','capabilities':{'protocol':1,'flags':14,'gesture_mask':5,'indicator_styles':[0,1,2],'button_control_modes':{'0':'stock','1':'custom','2':'locked'},'raw_led_control':False,'native_double_press':False},'images':{},'flashed':False,'hardware_tested':False,'limitations':['Physical short/hold detection retains stock display-enabled/schedule gating','Shared HID ACL may retain explicit ownership after app crash until mode release or actual BLE disconnect','Double press classified in Android only','Raw LED actions 2/3 return unsupported; application alternates display styles','Five-byte text windows; application performs scrolling']}
    out = ROOT/'firmware/candidates'
    for name,data in [('RT11CR_1.01.09_exclusive-candidate.bin',candidate),('RT11CR_1.01.10_stock-recovery.bin',recovery),('ring-control109-payload.bin',payload)]:
        path = out/name
        if path.exists() and path.read_bytes()!=data:
            raise ValueError('Refusing to replace different existing artifact: '+name)
        path.write_bytes(data)
        report['images'][name] = {'sha256':hashlib.sha256(data).hexdigest(),'bytes':len(data)}
    assert hashlib.sha256(STOCK.read_bytes()).hexdigest()==STOCK_SHA
    (out/'ring-control-build-report.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(report,indent=2))


if __name__ == '__main__':
    main()
