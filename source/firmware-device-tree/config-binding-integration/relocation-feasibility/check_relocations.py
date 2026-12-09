#!/usr/bin/env python3
"""Index-based read-only feasibility on the existing failed-link map."""
from pathlib import Path
import collections,hashlib,io,json,re,struct,subprocess,sys
from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection
from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB,CS_MODE_MCLASS
HERE=Path(__file__).resolve().parent;WORK=HERE.parent;BASE=HERE.parents[1];ROOT=BASE.parents[1];H=BASE/'runtime-port'
sys.dont_write_bytecode=True;sys.path.insert(0,str(H))
from stock17_name_check import bl
OBJECT=WORK/'configuration-bound-candidate.o';MAP=WORK/'strict-failure.map'
PIN='ed4e21a171ab9baf7a447fa621988acf82740111c362fa638f24099eecd8b9c6'
sha=lambda p:hashlib.sha256(p.read_bytes()).hexdigest()
def signed(value,bits):return value-(1<<bits) if value&(1<<(bits-1)) else value
def thumb_addend(raw):
    hi,lo=struct.unpack('<HH',raw)
    assert hi&0xf800==0xf000 and lo&0xd000==0xd000  # BL, notBLX/B.W
    s=hi>>10&1;j1=lo>>13&1;j2=lo>>11&1
    value=(s<<24)|((1^(j1^s))<<23)|((1^(j2^s))<<22)|((hi&1023)<<12)|((lo&2047)<<1)
    return signed(value,25)

def main():
    assert sha(OBJECT)==PIN
    protected=[OBJECT,MAP,H/'release-status.json',*[p for p in WORK.iterdir() if p.is_file() and p.suffix in ('.json','.ld','.py','.c','.S','.md','.o')]]
    before={str(p):sha(p) for p in protected}
    prior=json.loads((WORK/'map-checks.json').read_text());assert prior['map_sha256']==sha(MAP)
    assert prior['combine']['combined_sha256']==PIN and prior['all_present_allocations_bound_nonoverlapping']
    attempt=json.loads((WORK/'strict-attempt.json').read_text());assert attempt['attempt']==1 and attempt['returncode']!=0
    row=re.compile(r'^\s*([0-9a-f]+)\s+([0-9a-f]+)\s+([0-9a-f]+)\s+(\d+)\s+(.*)$')
    bases={};sizes={}
    for line in MAP.read_text().splitlines():
        m=row.match(line)
        if not m:continue
        item=m[5].strip();input_match=re.match(re.escape(str(OBJECT))+r':\(([^)]+)\)$',item)
        synthetic=re.match(r'<internal>:\((\.rodata\.cst16|\.rodata\.str1\.1)\)$',item)
        if input_match or synthetic:
            name=(input_match or synthetic)[1];assert name not in bases
            bases[name]=int(m[1],16);sizes[name]=int(m[3],16)
    elf=ELFFile(io.BytesIO(OBJECT.read_bytes()));sections=list(elf.iter_sections());symtab=elf.get_section_by_name('.symtab');symbols=list(symtab.iter_symbols())
    attributes=subprocess.run(['readelf','-A',str(OBJECT)],check=True,capture_output=True,text=True).stdout
    assert 'Tag_CPU_arch: v6S-M' in attributes and 'Tag_THUMB_ISA_use: Thumb-1' in attributes
    def kind(section_index,offset):
        marks=sorted((s['st_value']&~1,s.name[1]) for s in symbols if s['st_shndx']==section_index and re.match(r'^\$[td](?:\.|$)',s.name))
        prior=[k for value,k in marks if value<=offset]
        return prior[-1] if prior else None
    decoded=Cs(CS_ARCH_ARM,CS_MODE_THUMB|CS_MODE_MCLASS)
    records=[];unsupported=[];counts=collections.Counter();addends=collections.Counter();classes=collections.Counter();unresolved=[];veneers=[];displacements=[]
    duplicate_names={name:count for name,count in collections.Counter(s.name for s in symbols if s.name and s['st_info']['bind']=='STB_LOCAL' and s['st_info']['type']=='STT_FUNC').items() if count>1}
    for relsec_index,relsec in enumerate(sections):
        if not isinstance(relsec,RelocationSection):continue
        source_index=relsec['sh_info'];source=sections[source_index]
        if not source['sh_flags']&2:continue
        assert source.name in bases and sizes[source.name]==source['sh_size']
        table=elf.get_section(relsec['sh_link'])
        for relocation in relsec.iter_relocations():
            typ=relocation['r_info_type'];offset=relocation['r_offset'];index=relocation['r_info_sym'];symbol=table.get_symbol(index)
            entry=dict(relocation_section_index=relsec_index,symbol_table_index=relsec['sh_link'],symbol_index=index,
                source_section_index=source_index,source_section=source.name,source_offset=offset,place=hex(bases[source.name]+offset),
                type=typ,symbol_name=symbol.name,symbol_type=symbol['st_info']['type'],symbol_binding=symbol['st_info']['bind'],
                symbol_section_index=symbol['st_shndx'],symbol_relative_value=hex(symbol['st_value']))
            counts[typ]+=1
            if typ not in (2,10) or relsec['sh_type']!='SHT_REL':unsupported.append(entry);continue
            raw=source.data()[offset:offset+4];assert len(raw)==4
            addend=thumb_addend(raw) if typ==10 else signed(int.from_bytes(raw,'little'),32)
            entry.update(encoded_implicit_addend=addend,original_bytes=raw.hex());addends[(typ,addend)]+=1
            place=bases[source.name]+offset;target_index=symbol['st_shndx']
            if typ==10:
                assert source['sh_flags']&4 and kind(source_index,offset)=='t' and kind(source_index,offset+3)=='t'
                original=list(decoded.disasm(raw,place));assert len(original)==1 and original[0].mnemonic=='bl' and original[0].size==4
            else:
                assert place%4==0
                assert not source['sh_flags']&4 or kind(source_index,offset)=='d'
            if target_index=='SHN_UNDEF':
                assert typ==10
                entry['status']='genuine undefined target; no assumed address/state/range'
                unresolved.append(entry);records.append(entry);classes['SHN_UNDEF']+=1;continue
            if target_index=='SHN_ABS':
                value=symbol['st_value'];classes['SHN_ABS']+=1
            elif isinstance(target_index,int):
                target=sections[target_index];assert target.name in bases
                value=bases[target.name]+symbol['st_value'];classes['mapped defined section']+=1
                entry.update(target_section=target.name,target_section_base=hex(bases[target.name]))
            else:
                unsupported.append(entry);continue
            thumb=bool(symbol['st_info']['type']=='STT_FUNC' and symbol['st_value']&1)
            s=value&~1 if thumb else value
            entry.update(mapped_symbol_value=hex(value),thumb_function=thumb)
            if typ==2:
                relocated=((s+addend)|int(thumb))&0xffffffff
                entry.update(resolved_abs32_word=hex(relocated),status='resolvable32-bit value')
            else:
                assert addend==-4
                if not thumb:
                    entry['status']='requires interworking/veneer; not a legal directM0 Thumb call';veneers.append(entry);records.append(entry);continue
                assert isinstance(target_index,int) and sections[target_index]['sh_flags']&4
                assert kind(target_index,symbol['st_value']&~1)=='t'
                relocation_value=((s+addend)|1)-place
                displacement=relocation_value&~1;architectural_target=place+4+displacement
                assert architectural_target==s
                entry.update(branch_displacement=displacement,architectural_target=hex(architectural_target))
                if displacement&1 or not -(1<<22)<=displacement<(1<<22):
                    entry['status']='outside existing conservativeThumb BL encoder range; potential veneer cost';veneers.append(entry)
                else:
                    predicted=bl(place,architectural_target|1)
                    assert thumb_addend(predicted)==displacement
                    ins=list(decoded.disasm(predicted,place));assert len(ins)==1 and ins[0].mnemonic=='bl' and ins[0].size==4 and int(ins[0].op_str[1:],16)==architectural_target
                    entry.update(status='directThumb BL feasible; no veneer indicated',predicted_encoding_not_written=predicted.hex());displacements.append(displacement)
            records.append(entry)
    assert not unsupported,unsupported
    assert dict(counts)=={10:438,2:34} and len(records)==472
    assert classes['SHN_ABS']==0 and classes['SHN_UNDEF']==2 and classes['mapped defined section']==470
    assert sorted(x['symbol_name'] for x in unresolved)==['runtime_placement_model','runtime_placement_submit']
    assert not veneers and len(displacements)==436
    assert addends=={(10,-4):438,(2,0):34}
    pins=json.loads((H/'release-status.json').read_text())['sources_sha256'];assert len(pins)==195 and all(sha(ROOT/n)==v for n,v in pins.items())
    assert all(sha(Path(p))==v for p,v in before.items())
    report=dict(subject_sha256=PIN,failure_map_sha256=sha(MAP),relocation_count=472,types=dict(counts),
        input_implicit_addends=[dict(type=t,addend=a,count=n) for (t,a),n in addends.items()],
        exact_symbol_indices_used=True,duplicate_local_function_names=duplicate_names,resolution_classes=dict(classes),
        resolved_direct_thumb_calls=436,resolvable_abs32_words=34,genuine_undefined_uses=unresolved,
        minimum_displacement=min(displacements),maximum_displacement=max(displacements),maximum_absolute_displacement=max(map(abs,displacements)),
        conservative_thumb_range=[-(1<<22),(1<<22)-2],potential_veneers_for_resolved_uses=[],known_resolved_veneer_code_bytes_indicated=0,
        undefined_provider_state_range_and_cost_unqualified=True,unsupported_relocations=[],records=records,
        existing_encoder_path=str(H/'stock17_name_check.py'),existing_encoder_sha256=sha(H/'stock17_name_check.py'),
        formula_reference='https://github.com/ARM-software/abi-aa/blob/2025Q1/aaelf32/aaelf32.rst',
        decoder_correspondence='https://github.com/llvm/llvm-project/blob/llvmorg-21.1.8/lld/ELF/Arch/ARM.cpp',
        linker_or_packer_invoked=False,placement_attempt_count_unchanged=1,historical_layout_attempt_count_unchanged=3,candidate_map_inputs_unchanged=before,
        final_relocation_validation=False,physical_or_backend_validation=False,canonical195_inputs_unchanged=True,
        flash_ready=False,checker_sha256=sha(Path(__file__)))
    (HERE/'checks.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps({k:report[k] for k in ['relocation_count','resolved_direct_thumb_calls','resolvable_abs32_words','duplicate_local_function_names','minimum_displacement','maximum_displacement','maximum_absolute_displacement','potential_veneers_for_resolved_uses','placement_attempt_count_unchanged','flash_ready']},indent=2))
if __name__=='__main__':main()
