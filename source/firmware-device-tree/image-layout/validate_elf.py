#!/usr/bin/env python3
"""Validate current-ring ELF packaging inputs only; never qualify boot or hardware."""
from pathlib import Path
import hashlib,io,json,re,struct,sys
from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB,CS_MODE_MCLASS
from elftools.common.exceptions import ELFError
from elftools.elf.elffile import ELFFile

ROOT=Path(__file__).resolve().parents[3]
STOCK=ROOT/'firmware/original/R11C_1304/RT11C_1.00.17_251215.bin'
STOCK_PIN='2d0f480efde36a17bdd1896020fff2a4f2b3105da72077b1d0b9664a29aaf1c2'
APPEND_START,FLASH_END=0x8471cc,0x84a000
# Root-reviewed cold-boot trajectory and original HID retirement contracts.
# No caller-supplied ranges; the old callback table at845e2c is excluded.
RECLAIMED_RANGES=(
    (0x83864a,0x8386be,'037462799153db06b2abe572e1b96e31fa7683259d5e69251851d08772670f22'),
    (0x8386c0,0x838754,'15fdda03a7df2091201665d7b81d04172d03188e9018aa6ec03b8cedf22fbb08'),
    (0x845454,0x845680,'b6398a37c0b4fbebdda1e8f58a7654d228d6adf1fb2fc02d2dbb46a15ec3a980'),
    (0x845a00,0x845e2c,'6be65d25a8adce00abaf39678d3b96f03030603e1c2ca211459db918f448fc5d'),
)
RAM_START,RAM_END=0x20e030,0x20ec00
QUEUE='runtime_event_queue_storage'

def require(condition,reason):
    if not condition:raise ValueError(reason)

def reclaimed_range(start,end):
    return any(a<=start<end<=b for a,b,_ in RECLAIMED_RANGES)

def flash_range(start,end):
    return APPEND_START<=start<end<=FLASH_END or reclaimed_range(start,end)

def validate(path):
    return validate_bytes(Path(path).read_bytes())

def validate_bytes(data):
    try:return _validate(data)
    except (ELFError,struct.error,IndexError,KeyError,TypeError) as error:
        raise ValueError('Malformed ELF: '+str(error)) from error

def _validate(data):
    elf=ELFFile(io.BytesIO(data))
    require(elf.elfclass==32 and elf.little_endian and elf['e_machine']=='EM_ARM','Require ELF32 little-endian ARM')
    require(elf['e_type']=='ET_EXEC','Require ET_EXEC; got '+elf['e_type'])
    require(elf['e_version']=='EV_CURRENT','Unsupported ELF version')
    original=STOCK.read_bytes()
    require(hashlib.sha256(original).hexdigest()==STOCK_PIN,'Wrong exact current-ring stock base')
    for start,end,pin in RECLAIMED_RANGES:
        offset=start-0x826000+0x50
        require(hashlib.sha256(original[offset:offset+end-start]).hexdigest()==pin,'Reclaim original-byte pin mismatch')
    flash_start=0x826000+len(original)-0x50
    sections=list(elf.iter_sections())
    require(not any(s['sh_type'] in ('SHT_REL','SHT_RELA','SHT_RELR','SHT_DYNAMIC','SHT_DYNSYM') or s.name=='.interp' for s in sections),'Relocations or dynamic loader metadata present')
    tables=[s for s in sections if s['sh_type']=='SHT_SYMTAB']
    require(len(tables)==1,'Require one complete symbol table')
    symbols=list(tables[0].iter_symbols())
    require(symbols and symbols[0].name=='' and symbols[0]['st_shndx']=='SHN_UNDEF','Malformed null symbol')
    missing=[s.name or '<unnamed>' for s in symbols[1:] if s['st_shndx'] in ('SHN_UNDEF','SHN_COMMON')]
    require(not missing,'Undefined/common symbols: '+', '.join(missing))
    attributes=[s for s in sections if s['sh_type']=='SHT_ARM_ATTRIBUTES']
    require(len(attributes)==1,'Require ARM CPU attributes')
    files=[]
    for vendor in attributes[0].iter_subsections():
        require(vendor['vendor_name']=='aeabi','Unknown ARM attribute vendor')
        for scope in vendor.iter_subsubsections():
            require(scope.header.tag=='TAG_FILE','Scoped CPU attributes are unsupported')
            files.append({a.tag:a.value for a in scope.iter_attributes()})
    require(len(files)==1 and files[0].get('TAG_CPU_ARCH') in (11,12) and files[0].get('TAG_ARM_ISA_USE')==0 and files[0].get('TAG_THUMB_ISA_USE')==1,'Require v6-M/v6S-M, no ARM ISA, Thumb-1 attributes')
    allocated=[];instructions=0
    md=Cs(CS_ARCH_ARM,CS_MODE_THUMB|CS_MODE_MCLASS)
    for index,section in enumerate(sections):
        flags,size=int(section['sh_flags']),int(section['sh_size'])
        if section['sh_type']!='SHT_NOBITS':
            require(int(section['sh_offset'])+size<=len(data),'Section file range exceeds ELF')
        if not flags&2 or not size:continue
        start,end=int(section['sh_addr']),int(section['sh_addr'])+size
        alignment=int(section['sh_addralign'])
        aligned=alignment in (0,1) or alignment>1 and alignment&(alignment-1)==0 and start%alignment==0
        # These are the two actual compiler-generated immutable merge formats.
        # Never accept executable/writable merge data or ill-typed mixed output.
        typed_merge=(section['sh_type']=='SHT_PROGBITS' and (
            section.name=='.rodata.cst16' and flags==0x12 and section['sh_entsize']==16 and size%16==0 or
            section.name=='.rodata.str1.1' and flags==0x32 and section['sh_entsize']==1 and section.data().endswith(b'\0')))
        require((flags&~7==0 or typed_merge) and aligned,'Unsupported section flags/alignment')
        if flash_range(start,end):
            require(not flags&1 and section['sh_type'] in ('SHT_PROGBITS','SHT_ARM_EXIDX'),'Flash must contain read-only initialized sections')
        else:
            require(RAM_START<=start<end<=RAM_END and flags&1 and not flags&4 and section['sh_type']=='SHT_NOBITS','Allocated section outside flash/private RAM contract: '+section.name)
        allocated.append((start,end,index,section.name))
        if not flags&4:continue
        mappings=sorted({(int(s['st_value'])&~1,s.name.split('.')[0]) for s in symbols if s['st_shndx']==index and re.match(r'^\$[atd](?:\.|$)',s.name)})
        require(mappings and mappings[0]==(start,'$t'),'Missing initial Thumb mapping: '+section.name)
        for i,(begin,kind) in enumerate(mappings):
            finish=mappings[i+1][0] if i+1<len(mappings) else end
            require(start<=begin<finish<=end and kind in ('$t','$d'),'Invalid/non-Thumb code mapping')
            if kind=='$d':continue
            block=section.data()[begin-start:finish-start]
            decoded=list(md.disasm(block,begin))
            require(sum(x.size for x in decoded)==len(block),'Undecodable Thumb code')
            for x in decoded:
                require(not x.mnemonic.startswith('it') and x.mnemonic not in ('cbz','cbnz') and (x.size==2 or x.mnemonic=='bl' or x.mnemonic=='mrs' and re.fullmatch(r'r(?:[0-9]|1[0-2]), (?:primask|ipsr)',x.op_str) or x.mnemonic=='msr' and re.fullmatch(r'primask, r(?:[0-9]|1[0-2])',x.op_str)),'Instruction outside existing v6-M qualification: '+x.mnemonic+' '+x.op_str)
            instructions+=len(decoded)
    require(instructions>0,'No qualified executable code')
    allocated.sort()
    require(all(a[1]<=b[0] for a,b in zip(allocated,allocated[1:])),'Overlapping allocated sections')
    entry=int(elf['e_entry'])
    require(entry&1 and any(a<=entry&~1<b and int(sections[i]['sh_flags'])&4 for a,b,i,_ in allocated),'Entry must be Thumb code in approved flash')
    queue=[s for s in symbols if s.name==QUEUE]
    require(len(queue)==1 and queue[0]['st_value']==0x20e87c and queue[0]['st_size']==600 and queue[0]['st_info']['type']=='STT_OBJECT' and any(i==queue[0]['st_shndx'] and RAM_START<=a<=0x20e87c and 0x20ead4<=b<=RAM_END for a,b,i,_ in allocated),'Queue must be a real 600-byte private RAM object at 0x20e87c')
    loads=[]
    for segment in elf.iter_segments():
        require(segment['p_type'] not in ('PT_INTERP','PT_DYNAMIC','PT_TLS'),'Dynamic loader/TLS segment present')
        if segment['p_type']!='PT_LOAD':continue
        start,end=int(segment['p_vaddr']),int(segment['p_vaddr'])+int(segment['p_memsz'])
        size=int(segment['p_filesz'])
        require(segment['p_paddr']==start and 0<=size<=segment['p_memsz'] and segment['p_offset']+size<=len(data),'Invalid load segment or unsupported RAM initializer')
        if not segment['p_memsz']:continue
        require(flash_range(start,end) and size==end-start and not segment['p_flags']&2 or RAM_START<=start<end<=RAM_END and size==0 and segment['p_flags']&2 and not segment['p_flags']&1,'Load segment outside append/private RAM contract')
        loads.append((start,end))
    loads.sort()
    require(loads and all(a[1]<=b[0] for a,b in zip(loads,loads[1:])),'Missing or overlapping load segments')
    require(all(any(a<=start<end<=b for a,b in loads) for start,end,_,_ in allocated),'Allocated section missing a load segment')
    return {'elf_sha256':hashlib.sha256(data).hexdigest(),'flash_start':hex(flash_start),'flash_end_exclusive':hex(FLASH_END),
            'allocated_ranges':[{'name':name,'start':hex(a),'end_exclusive':hex(b)} for a,b,_,name in allocated],
            'instructions_checked':instructions,'undefined_symbols':0,'queue_address':hex(queue[0]['st_value']),
            'reclaim_original_pins_verified':True,'input_layout_valid':True,'boot_loader_proven':False,'hardware_proven':False,'flash_ready':False}

if __name__=='__main__':
    if len(sys.argv)!=2:raise SystemExit('Usage: /usr/bin/python3.13 validate_elf.py INPUT.elf')
    try:print(json.dumps(validate(sys.argv[1]),indent=2))
    except (OSError,ValueError) as error:raise SystemExit('ELF rejected: '+str(error))
