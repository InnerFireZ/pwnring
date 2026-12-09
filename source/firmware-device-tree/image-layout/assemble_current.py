"""Assemble current-ring OTA bytes for offline verification; never publish or approve."""
import hashlib,io
from elftools.elf.elffile import ELFFile
import metadata
import reviewed_patches
from validate_elf import flash_range,reclaimed_range

LOAD=0x826000
REQUIRED_DISABLE_PATCHES=((0x838648,'7047'),(0x8386be,'7047'),(0x83a964,'ff207047'),(0x83b2a6,'0121'))
REQUIRED_SOURCE_HOOKS=((0x83b224,'pwn_stock17_menu_next'),(0x83b24e,'pwn_stock17_menu_restore'),(0x82b400,'pwn_stock17_heart_request_gate'))

def assemble(elf_bytes):
    data=bytes(elf_bytes)
    plan=reviewed_patches.from_bytes(data)
    for address,replacement in REQUIRED_DISABLE_PATCHES:
        if sum(int(p['address'],16)==address and p['replacement']==replacement for p in plan['reviewed_patches'])!=1:
            raise ValueError('Required retired-feature entry disable missing or ambiguous: '+hex(address))
    for address,purpose in REQUIRED_SOURCE_HOOKS:
        if sum(int(p['address'],16)==address and p['purpose']==purpose for p in plan['reviewed_patches'])!=1:
            raise ValueError('Required menu/heart source hook missing or ambiguous: '+hex(address))
    original=metadata.STOCK.read_bytes()
    if hashlib.sha256(original).hexdigest()!=metadata.PIN:
        raise ValueError('Wrong exact current-ring stock base')
    elf=ELFFile(io.BytesIO(data))
    flash_start=LOAD+len(original)-0x50
    sections=[s for s in elf.iter_sections() if s['sh_flags']&2 and s['sh_size'] and flash_range(int(s['sh_addr']),int(s['sh_addr'])+int(s['sh_size']))]
    end=max([flash_start]+[int(s['sh_addr'])+int(s['sh_size']) for s in sections])
    length=(end-LOAD+0x50+3)&~3
    if length<len(original) or length>0x24050:
        raise ValueError('Assembled OTA exceeds exact current-ring package bounds')
    image=bytearray(original+bytes([255])*(length-len(original)))
    reclaimed_written=set()
    for section in sections:
        offset=int(section['sh_addr'])-LOAD+0x50
        content=section.data()
        if (offset<len(original) and not reclaimed_range(int(section['sh_addr']),int(section['sh_addr'])+len(content))) or offset+len(content)>length:
            raise ValueError('Appended section would overwrite original firmware or exceed bounds')
        image[offset:offset+len(content)]=content
        if offset<len(original):reclaimed_written.update(range(offset,offset+len(content)))
    allowed=set(range(4,16))|set(range(0x56,0x5c))|{i for at in metadata.VERSION_OFFSETS for i in range(at,at+7)}
    allowed.update(reclaimed_written)
    for patch in plan['reviewed_patches']:
        offset=int(patch['package_offset'],16)
        old,new=bytes.fromhex(patch['expected']),bytes.fromhex(patch['replacement'])
        if image[offset:offset+len(old)]!=old:
            raise ValueError('Original hook bytes changed during assembly')
        image[offset:offset+len(new)]=new
        allowed.update(range(offset,offset+len(new)))
    result=metadata.finalize(image)
    if len(result)!=length or any(a!=b and i not in allowed for i,(a,b) in enumerate(zip(original,result))):
        raise ValueError('Unreviewed original-firmware modification')
    return result,{'sha256':hashlib.sha256(result).hexdigest(),'bytes':len(result),
        'elf_sha256':hashlib.sha256(data).hexdigest(),'base_sha256':metadata.PIN,
        'hardware':'RT11C_V1.0','target_version':'RT11C_1.04.01_251215',
        'native_patch_sites':len(plan['reviewed_patches']),'stock_diff_verified':True,
        'appended_sections':[{'name':s.name,'address':hex(s['sh_addr']),'bytes':s['sh_size']} for s in sections if s['sh_addr']>=flash_start],
        'reclaimed_sections':[{'name':s.name,'address':hex(s['sh_addr']),'bytes':s['sh_size']} for s in sections if s['sh_addr']<flash_start],
        'trajectory_entries_disabled':True,
        'legacy_hid_service_retired':True,
        'heart_menu_hooks_patched':True,'manual_heart_request_hook_patched':True,
        'complete_activation_manifest':False,'install_approved':False,'artifact_written':False,'flash_ready':False}

def verify(image,elf_bytes):
    expected,report=assemble(elf_bytes)
    if bytes(image)!=expected:
        raise ValueError('Package differs from independently validated ELF and reviewed stock patch plan')
    return report
