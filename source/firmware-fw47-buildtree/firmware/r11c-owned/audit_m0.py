"""Frozen component's conservative ISA rule, with owned-object storage reporting."""
import io,re,subprocess
from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB,CS_MODE_MCLASS
from elftools.elf.elffile import ELFFile
def inspect(path):
    elf=ELFFile(io.BytesIO(path.read_bytes()));assert elf['e_machine']=='EM_ARM'
    assert elf.elfclass==32 and elf.little_endian
    attrs=subprocess.check_output(['readelf','-A',str(path)],text=True)
    assert re.search(r'Tag_CPU_arch:\s+v6S-M\b',attrs),attrs
    assert re.search(r'Tag_THUMB_ISA_use:\s+Thumb-1\b',attrs),attrs
    symbols=list(elf.get_section_by_name('.symtab').iter_symbols())
    missing=sorted(s.name for s in symbols if s.name and s['st_shndx']=='SHN_UNDEF')
    md=Cs(CS_ARCH_ARM,CS_MODE_THUMB|CS_MODE_MCLASS);count=0;sections=[];barriers=[]
    # Coordinator-approved ARMv6-M CMSIS SY encodings only. The historical
    # component validator is unchanged; other wide instructions still fail.
    sy_barriers={bytes.fromhex('bff35f8f'):'dmb',bytes.fromhex('bff34f8f'):'dsb',bytes.fromhex('bff36f8f'):'isb'}
    for index,section in enumerate(elf.iter_sections()):
        bits,size=int(section['sh_flags']),int(section['sh_size']);base=int(section['sh_addr'])
        if bits&2 and size:sections.append(dict(name=section.name,bytes=size,flags=bits,type=section['sh_type']))
        if not(bits&4 and size):continue
        mappings=sorted({(int(s['st_value'])&~1,s.name.split('.')[0]) for s in symbols
          if s['st_shndx']==index and re.match(r'^\$[td](?:\.|$)',s.name)})
        assert mappings and mappings[0]==(base,'$t'),(section.name,mappings)
        for i,(start,kind) in enumerate(mappings):
            end=mappings[i+1][0] if i+1<len(mappings) else base+size
            assert base<=start<end<=base+size
            if kind!='$t':continue
            data=section.data()[start-base:end-base];instructions=list(md.disasm(data,start))
            assert sum(x.size for x in instructions)==len(data)
            for x in instructions:
                assert not x.mnemonic.startswith('it') and x.mnemonic not in ('cbz','cbnz')
                barrier=bytes(x.bytes) in sy_barriers and sy_barriers[bytes(x.bytes)]==x.mnemonic and x.op_str=='sy'
                if barrier:barriers.append(dict(section=section.name,address=x.address,instruction=x.mnemonic+' sy',bytes=x.bytes.hex()))
                assert x.size==2 or x.mnemonic=='bl' or barrier or (
                  x.mnemonic=='mrs' and re.fullmatch(r'r(?:[0-9]|1[0-2]), (?:primask|ipsr|msp|psp|control)',x.op_str)) or (
                  x.mnemonic=='msr' and re.fullmatch(r'primask, r(?:[0-9]|1[0-2])',x.op_str)),(x.mnemonic,x.op_str)
            count+=len(instructions)
    return dict(type=elf['e_type'],cpu_attributes=attrs,instructions_checked=count,exact_armv6m_sy_barriers=barriers,
                unbound_symbols=missing,allocated_sections=sections)
