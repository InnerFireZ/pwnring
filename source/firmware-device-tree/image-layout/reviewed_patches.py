#!/usr/bin/env python3
"""Plan only byte-qualified current-ring patches; never write or approve firmware."""
from pathlib import Path
import hashlib,io,json,struct,sys
from elftools.elf.elffile import ELFFile
from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB,CS_MODE_MCLASS
import metadata
from validate_elf import validate_bytes,flash_range

CALLS=(
    (0x826708,'fff7a2fe','pwn_stock17_ram_initialize'),
    (0x826878,'06f0adfb','pwn_stock17_app_io'),
    (0x8269ac,'06f022ff','pwn_stock17_services_initialize'),
    (0x82d40a,'0ef022fd','pwn_stock17_name_get'),
    (0x82d5c4,'0ef0a6fe','pwn_stock17_adv_set'),
    (0x82d5d0,'0ef0a7fc','pwn_stock17_name_set'),
    (0x82d626,'0ef075fe','pwn_stock17_adv_set'),
    (0x83b5e4,'fff7aaff','pwn_stock17_button_gpio'),
    (0x83b536,'eef7abfb','pwn_stock17_button_timer'),
    (0x83b4f8,'fff756fe','pwn_stock17_button_short'),
    (0x83b4dc,'fdf7f5fa','pwn_stock17_button_hold'),
    # Middle of the eight-byte standalone-release entry trampoline.
    (0x83b472,'00200872','pwn_stock17_button_release'),
    # Original non-BL instruction pairs; each is exactly four bytes.
    (0x83b224,'401cc0b2','pwn_stock17_menu_next'),
    (0x83b24e,'68790028','pwn_stock17_menu_restore'),
    (0x82b400,'fdf765fc','pwn_stock17_heart_request_gate'),
)
FIXED_PATCHES=(
    (0x826730,'14580000','ac640000','expanded stock BSS length'),
    (0x82d7f6,'0520','0620','service capacity 5 to 6'),
    (0x838648,'70b5','7047','disable trajectory callback with retained BX LR'),
    (0x8386be,'10b5','7047','disable trajectory starter with retained BX LR'),
    (0x83b470,'9949','08b5','standalone release: push r3/lr for aligned call'),
    (0x83b476,'7047','08bd','standalone release: restore r3/pc'),
    (0x83a964,'3eb51549','ff207047','retire original HID registration: return invalid service 255'),
    (0x83b2a6,'0321','0121','cold menu default: normal page 1 instead of retired heart page 3'),
)

def thumb_bl(address,target):
    offset=target-address-4
    if not 0<=address<=0xffffffff or not 0<=target<=0xffffffff or address&1 or target&1 or not -(1<<24)<=offset<(1<<24):
        raise ValueError('Unaligned or out-of-range Thumb BL')
    s=(offset>>24)&1
    j1=1^((offset>>23)&1)^s
    j2=1^((offset>>22)&1)^s
    return struct.pack('<HH',0xf000|(s<<10)|((offset>>12)&1023),0xd000|(j1<<13)|(j2<<11)|((offset>>1)&2047))

def plan(symbols):
    stock=metadata.STOCK.read_bytes()
    if hashlib.sha256(stock).hexdigest()!=metadata.PIN:
        raise ValueError('Wrong exact current-ring stock base')
    changes=[]
    for address,expected,symbol in CALLS:
        target=symbols.get(symbol,0)
        if not target&1 or not flash_range(target&~1,(target&~1)+2):
            raise ValueError('Missing or misplaced Thumb hook: '+symbol)
        changes.append((address,expected,thumb_bl(address,target&~1).hex(),symbol))
    changes.extend(FIXED_PATCHES)
    output=[];occupied=set()
    for address,before,after,purpose in changes:
        old,new=bytes.fromhex(before),bytes.fromhex(after)
        offset=address-0x826000+0x50
        if len(old)!=len(new) or stock[offset:offset+len(old)]!=old:
            raise ValueError('Pinned original bytes mismatch at '+hex(address))
        positions=set(range(offset,offset+len(old)))
        if positions&occupied:raise ValueError('Overlapping reviewed patches')
        occupied|=positions
        output.append({'address':hex(address),'package_offset':hex(offset),'expected':before,'replacement':after,'purpose':purpose})
    return output


def instruction_entry(elf,index,address):
    section=elf.get_section(index)
    mappings=sorted({(int(s['st_value'])&~1,s.name.split('.')[0])
        for s in elf.get_section_by_name('.symtab').iter_symbols()
        if s['st_shndx']==index and (s.name in ('$t','$d') or s.name.startswith(('$t.','$d.')))})
    for i,(start,kind) in enumerate(mappings):
        end=mappings[i+1][0] if i+1<len(mappings) else int(section['sh_addr'])+int(section['sh_size'])
        if not start<=address<end:continue
        if kind!='$t':return False
        offset=start-int(section['sh_addr'])
        md=Cs(CS_ARCH_ARM,CS_MODE_THUMB|CS_MODE_MCLASS)
        return any(x.address==address for x in md.disasm(section.data()[offset:offset+end-start],start))
    return False

def from_elf(path):
    return from_bytes(Path(path).read_bytes())

def from_bytes(data):
    data=bytes(data)
    validation=validate_bytes(data)
    elf=ELFFile(io.BytesIO(data))
    required={name for _,_,name in CALLS};symbols={}
    for symbol in elf.get_section_by_name('.symtab').iter_symbols():
        if symbol.name not in required:continue
        index=symbol['st_shndx']
        section=elf.get_section(index) if isinstance(index,int) else None
        address=int(symbol['st_value'])&~1
        valid=section is not None and int(section['sh_flags'])&4 and int(symbol['st_size'])>=2 and int(section['sh_addr'])<=address<address+int(symbol['st_size'])<=int(section['sh_addr'])+int(section['sh_size'])
        if symbol.name in symbols or symbol['st_info']['type']!='STT_FUNC' or not valid or not instruction_entry(elf,index,address):
            raise ValueError('Ambiguous/non-function hook: '+symbol.name)
        symbols[symbol.name]=int(symbol['st_value'])
    return {'elf_validation':validation,'reviewed_patches':plan(symbols),
            'complete_activation_manifest':False,'firmware_package_created':False,'flash_ready':False}

if __name__=='__main__':
    if len(sys.argv)!=2:raise SystemExit('Usage: reviewed_patches.py CURRENT.elf')
    try:print(json.dumps(from_elf(Path(sys.argv[1])),indent=2))
    except (ValueError,OSError) as error:raise SystemExit(str(error))
