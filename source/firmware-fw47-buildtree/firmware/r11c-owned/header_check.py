"""Use actual target-compiled SDK types, never hand-guessed header offsets."""
import hashlib,io,struct
from elftools.elf.elffile import ELFFile
FIELDS=['struct_size','exe_base','load_base','load_len','image_base','uuid','uuid_size']
UUID='f94c6b7e11c5eb118282f74a0c0cef5b'
def prepare(flags,out,run):
    source=out/'header-layout.c';obj=out/'header-layout.o'
    source.write_text('''#include <stdint.h>
#include <stddef.h>
#include "rtl876x.h"
#include "patch_header_check.h"
const uint32_t pwn_header_layout[] = {
 sizeof(T_IMG_HEADER_FORMAT),offsetof(T_IMG_HEADER_FORMAT,exe_base),
 offsetof(T_IMG_HEADER_FORMAT,load_base),offsetof(T_IMG_HEADER_FORMAT,load_len),
 offsetof(T_IMG_HEADER_FORMAT,image_base),offsetof(T_IMG_HEADER_FORMAT,uuid),
 sizeof(((T_IMG_HEADER_FORMAT*)0)->uuid)};
const T_IMG_HEADER_FORMAT pwn_xip_mask={.ctrl_header.ctrl_flag.flag_value.xip=1};
const T_IMG_HEADER_FORMAT pwn_enc_mask={.ctrl_header.ctrl_flag.flag_value.enc=1};
''')
    result=run([*flags,'-c',source,'-o',obj])
    assert result['returncode']==0,result['stderr']
    elf=ELFFile(io.BytesIO(obj.read_bytes()))
    def data(name):
        sym=elf.get_section_by_name('.symtab').get_symbol_by_name(name)[0]
        return elf.get_section(sym['st_shndx']).data()[sym['st_value']:sym['st_value']+sym['st_size']]
    layout=dict(zip(FIELDS,struct.unpack('<7I',data('pwn_header_layout'))))
    layout.update(xip_mask=data('pwn_xip_mask').hex(),enc_mask=data('pwn_enc_mask').hex(),
                  object_sha256=hashlib.sha256(obj.read_bytes()).hexdigest(),compile=result)
    return layout,source,obj
def fields(raw,layout):
    assert len(raw)>=layout['struct_size']
    values={name:struct.unpack_from('<I',raw,layout[name])[0] for name in ['exe_base','load_base','load_len','image_base']}
    values['uuid']=raw[layout['uuid']:layout['uuid']+layout['uuid_size']].hex()
    assert values==dict(exe_base=0x826400,load_base=0x826400,load_len=0,image_base=0x826000,uuid=UUID),values
    xip=bytes.fromhex(layout['xip_mask']);enc=bytes.fromhex(layout['enc_mask'])
    assert sum(x.bit_count() for x in xip)==sum(x.bit_count() for x in enc)==1
    assert all((a&b)==b for a,b in zip(raw,xip)) and all(not(a&b) for a,b in zip(raw,enc))
    return values
def references(root,layout):
    result=[]
    for version,digest in [('12','cb9cc77ff9db034d36f302bb6b85617d36970455e6e7a7b3200917d4520e968a'),
                           ('17','2d0f480efde36a17bdd1896020fff2a4f2b3105da72077b1d0b9664a29aaf1c2')]:
        date='250610' if version=='12' else '251215'
        path=root/f'firmware/original/R11C_1304/RT11C_1.00.{version}_{date}.bin'
        raw=path.read_bytes();assert hashlib.sha256(raw).hexdigest()==digest
        result.append(dict(version=version,sha256=digest,fields=fields(raw[80:],layout)))
    return result
def executable(path,layout):
    elf=ELFFile(io.BytesIO(path.read_bytes()));syms=elf.get_section_by_name('.symtab')
    img=syms.get_symbol_by_name('img_header')[0];section=elf.get_section(img['st_shndx'])
    offset=img['st_value']-section['sh_addr'];assert img['st_value']==0x826000
    values=fields(section.data()[offset:],layout)
    reset=elf.get_section_by_name('FLASH_START_ADDR');entry=reset.data()
    system=syms.get_symbol_by_name('SystemInit')[0]['st_value']|1
    assert reset['sh_addr']==0x826400 and entry[:4]==bytes.fromhex('00480047')
    assert struct.unpack_from('<I',entry,4)[0]==system
    return dict(fields=values,struct_size=layout['struct_size'],reset_bytes=entry[:8].hex(),
                literal_matches_thumb_system_init=system,boot_proven=False)
