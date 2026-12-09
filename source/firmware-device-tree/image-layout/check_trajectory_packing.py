#!/usr/bin/env python3
"""Fixed root-reviewed trajectory ranges: temporary packing and strict whole-object map."""
from pathlib import Path
import hashlib,io,json,re,shutil,struct,subprocess,tempfile
from elftools.elf.elffile import ELFFile
from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB,CS_MODE_MCLASS
# Historical executable/measurement remains on its frozen19-site pipeline.
import sys
_history=Path(__file__).resolve().parent/'history/8d7c-19-site'
_snapshot=json.loads((_history/'snapshot.json').read_text())
for _name in ('current-ring.ld','validate_elf.py','reviewed_patches.py','assemble_current.py','link_current.py','metadata.py'):
    assert hashlib.sha256((_history/_name).read_bytes()).hexdigest()==_snapshot['files'][_name]['snapshot_sha256']
sys.path.insert(0,str(_history))
import assemble_current,link_current,metadata,reviewed_patches,validate_elf
from check_link_current import ASSEMBLY

HERE=Path(__file__).resolve().parent
ROOT=metadata.ROOT
CONTRACT=HERE.parent/'gesture-reclaim-review/trajectory-reclaim-contract.json'
CONTRACT_PIN='d200fdb0741bcfa47594afbfd375c9162b88c9563e25c1bb02086da8dcf8d2aa'
OBJECT_PIN='dec9b89ba59d6283541c2167377a7af7b9de93c33d7cd76a40f22185672435a2'
HISTORICAL_LINKER_PIN='6f27a65b482fc3c8bce66bbc99ac99198e113f71082b0b930c945fd19944cf41'
SERVICE='pwn_stock17_services_initialize'


def main():
    original=metadata.STOCK.read_bytes();assert hashlib.sha256(original).hexdigest()==metadata.PIN
    assert hashlib.sha256((HERE/'trajectory-820-only.ld').read_bytes()).hexdigest()==HISTORICAL_LINKER_PIN
    contract_bytes=CONTRACT.read_bytes();assert hashlib.sha256(contract_bytes).hexdigest()==CONTRACT_PIN
    contract=json.loads(contract_bytes)
    assert [(int(r['start'],16),int(r['end_exclusive'],16),r['sha256']) for r in contract['overwrite_ranges']]==list(validate_elf.RECLAIMED_RANGES[:3])
    assert sum(b-a for a,b,_ in validate_elf.RECLAIMED_RANGES[:3])==820
    assert {(a,old,new) for a,old,new,_ in reviewed_patches.FIXED_PATCHES if a in (0x838648,0x8386be)}=={(int(p['address'],16),p['expected'],p['replacement']) for p in contract['required_disable_patches']}
    rejected=[]
    def reject(name,action):
        try:action()
        except ValueError:rejected.append(name)
        else:raise AssertionError('Accepted '+name)
    with tempfile.TemporaryDirectory(prefix='r11c-trajectory-pack-',dir='/tmp') as directory:
        d=Path(directory)
        def fixture(name,kind='valid'):
            source=d/(name+'.s');obj=d/(name+'.o');out=d/(name+'.elf');text=ASSEMBLY
            for symbol in sorted({n for _,_,n in reviewed_patches.CALLS}-{'pwn_stock17_ram_initialize'}):
                section='.text.exit_mode' if symbol==SERVICE else '.text'
                if symbol==SERVICE and kind=='middle':
                    text+='\n.section '+section+',"ax",%progbits\n.balign 2\n.thumb_func\nservice_base:\n bl service_base\n.global '+SERVICE+'\n.type '+SERVICE+',%function\n.thumb_set '+SERVICE+',service_base+2\n.size '+SERVICE+',2\n';continue
                body='.word 0x47704770' if symbol==SERVICE and kind=='literal' else 'nop\n bx lr'
                text+='\n.section '+section+',"ax",%progbits\n.balign 2\n.global '+symbol+'\n.type '+symbol+',%function\n.thumb_func\n'+symbol+':\n '+body+'\n.size '+symbol+',.-'+symbol+'\n'
            for section,symbol in [('orbit_device_execution_indicator','fixture_b'),('orbit_hid_valid','fixture_c')]:
                text+='\n.section .text.'+section+',"ax",%progbits\n.balign 4\n.global '+symbol+'\n.type '+symbol+',%function\n.thumb_func\n'+symbol+':\n nop\n bx lr\n.size '+symbol+',.-'+symbol+'\n'
            source.write_text(text)
            subprocess.run([shutil.which('clang'),'--target=arm-none-eabi','-mcpu=cortex-m0plus','-mthumb','-c',str(source),'-o',str(obj)],check=True,capture_output=True,timeout=30)
            link_current.link(obj,out);return out.read_bytes()
        valid=fixture('valid');elf=ELFFile(io.BytesIO(valid))
        assert validate_elf.validate_bytes(valid)['reclaim_original_pins_verified']
        plan=reviewed_patches.from_bytes(valid);image,report=assemble_current.assemble(valid)
        assert len(plan['reviewed_patches'])==19 and len(report['reclaimed_sections'])==3
        assert assemble_current.verify(image,valid)==report and report['trajectory_entries_disabled']
        assert not report['install_approved'] and not report['complete_activation_manifest'] and not report['flash_ready']
        allowed=set(range(4,16))|set(range(0x56,0x5c))|{i for at in metadata.VERSION_OFFSETS for i in range(at,at+7)}
        used=set()
        for s in elf.iter_sections():
            if s['sh_flags']&2 and s['sh_size'] and validate_elf.reclaimed_range(s['sh_addr'],s['sh_addr']+s['sh_size']):
                at=s['sh_addr']-0x826000+0x50;used.update(range(at,at+s['sh_size']));assert image[at:at+s['sh_size']]==s.data()
        allowed|=used
        for p in plan['reviewed_patches']:
            at=int(p['package_offset'],16);value=bytes.fromhex(p['replacement']);allowed.update(range(at,at+len(value)));assert image[at:at+len(value)]==value
        assert all(a==b or i in allowed for i,(a,b) in enumerate(zip(original,image)))
        for guard in contract['unchanged_neighbor_guards']:
            at=int(guard['address'],16)-0x826000+0x50;value=bytes.fromhex(guard['expected']);assert original[at:at+len(value)]==image[at:at+len(value)]==value
        service=next(p for p in plan['reviewed_patches'] if p['purpose']==SERVICE)
        md=Cs(CS_ARCH_ARM,CS_MODE_THUMB|CS_MODE_MCLASS);decoded=list(md.disasm(bytes.fromhex(service['replacement']),int(service['address'],16)))
        assert len(decoded)==1 and decoded[0].mnemonic=='bl' and decoded[0].op_str=='#0x83864a'
        for a,b,_ in validate_elf.RECLAIMED_RANGES:
            assert validate_elf.flash_range(a,b) and not validate_elf.flash_range(a-2,b) and not validate_elf.flash_range(a,b+2)
        assert not validate_elf.flash_range(0x83864a,0x838754)
        reject('literal_reclaimed_hook',lambda:reviewed_patches.from_bytes(fixture('literal',kind='literal')))
        reject('mid_instruction_reclaimed_hook',lambda:reviewed_patches.from_bytes(fixture('middle',kind='middle')))
        sections=list(elf.iter_sections());index=next(i for i,s in enumerate(sections) if s.name=='.reclaim_a');section=sections[index]
        for name,offset,value in [('outside_fixed_range',12,0x828800),('writeable_reclaim',8,7),('wrong_reclaim_alignment',32,4)]:
            bad=bytearray(valid);struct.pack_into('<I',bad,elf['e_shoff']+index*elf['e_shentsize']+offset,value)
            reject(name,lambda bad=bad:validate_elf.validate_bytes(bytes(bad)))
        bad=bytearray(valid);bad[section['sh_offset']:section['sh_offset']+4]=bytes.fromhex('40f20100')
        reject('reclaimed_unsupported_instruction',lambda:validate_elf.validate_bytes(bytes(bad)))
        def reseal(data):
            data=bytearray(data);struct.pack_into('<H',data,0x56,metadata.crc16(data[0x450:]));struct.pack_into('<I',data,12,sum(data[80:])&0xffffffff);return bytes(data)
        unused=next(i for a,b,_ in validate_elf.RECLAIMED_RANGES for i in range(a-0x826000+0x50,b-0x826000+0x50) if i not in used)
        for name,at in [('missing_first_stub',0x838648-0x826000+0x50),('missing_second_stub',0x8386be-0x826000+0x50),('unused_reclaim_byte',unused),('outside_original_byte',0x1000)]:
            bad=bytearray(image);bad[at]^=1;bad=reseal(bad)
            reject(name,lambda bad=bad:assemble_current.verify(bad,valid))
        # The whole actual object is linked strictly. Undefined providers remain errors.
        object_path=HERE/'trajectory-baseline-dec9.o'
        object_data=object_path.read_bytes();assert hashlib.sha256(object_data).hexdigest()==OBJECT_PIN
        snapshot=d/'whole-dec9.o';snapshot.write_bytes(object_data);output=d/'strict-runtime.elf';mapfile=d/'strict-layout.map'
        # Preserve the exact historical three-range baseline measurement.
        command=[str(link_current.LLD),'--no-undefined','--fatal-warnings','--orphan-handling=error','--sort-section=alignment','-T',str(HERE/'trajectory-820-only.ld'),'-Map='+str(mapfile),str(snapshot),'-o',str(output)]
        result=subprocess.run(command,capture_output=True,text=True,timeout=60)
        assert result.returncode!=0 and not output.exists() and mapfile.exists()
        assert set(re.findall(r'undefined symbol: (\w+)',result.stderr))=={'runtime_notify','sec_port_apply_pairable'}
        maptext=mapfile.read_text();source=ELFFile(io.BytesIO(object_data))
        inputs={s.name:s for s in source.iter_sections() if s['sh_flags']&2 and s['sh_type']!='SHT_NOBITS' and s['sh_size']}
        rows=[];outputs={}
        for line in maptext.splitlines():
            m=re.fullmatch(r'\s*([0-9a-f]+)\s+([0-9a-f]+)\s+([0-9a-f]+)\s+(\d+)\s+(.+?)\s*',line)
            if not m:continue
            address,size,alignment=int(m[1],16),int(m[3],16),int(m[4]);label=m[5]
            part=re.search(r':\(([^)]+)\)$',label)
            if part and part[1] in inputs:
                s=inputs[part[1]];assert size==s['sh_size'] and address%s['sh_addralign']==0 and validate_elf.flash_range(address,address+size)
                rows.append({'name':part[1],'address':hex(address),'bytes':size,'alignment':alignment})
            if label in ('.reclaim_a','.reclaim_b','.reclaim_c','.text','.rodata'):
                outputs[label]={'start':address,'bytes':size,'end_exclusive':address+size}
        assert len(rows)==len(inputs) and {r['name'] for r in rows}==set(inputs)
        assert sum(r['bytes'] for r in rows)==12119
        assert [outputs[n]['bytes'] for n in ('.reclaim_a','.reclaim_b','.reclaim_c')]==[114,148,556]
        exports=[s.name for s in source.get_section_by_name('.symtab').iter_symbols() if s.name and s['st_shndx']!='SHN_UNDEF' and s['st_info']['bind']=='STB_GLOBAL' and s['st_info']['type']=='STT_FUNC']
        map_names={line.split()[-1] for line in maptext.splitlines() if line.split()}
        assert set(exports)<=map_names and {'pwnring_stage_level','pwnring_stage_resolve'}<=map_names
        append_end=max(outputs[n]['end_exclusive'] for n in ('.text','.rodata'));rounded=(append_end+3)&~3
        assert rounded<=0x84a000
        diagnostic={'object_sha256':OBJECT_PIN,'input_flash_sections_retained':len(rows),'input_flash_bytes_retained':sum(r['bytes'] for r in rows),
          'global_function_exports_retained':len(exports),'staging_exports_retained':True,'actual_link_map_sections':outputs,
          'reclaim_bytes_actually_selected':818,'append_span_bytes':append_end-0x8471cc,'append_span_rounded4':rounded-0x8471cc,
          'append_headroom_before_missing_providers_bytes':0x84a000-rounded,'undefined_symbols':['runtime_notify','sec_port_apply_pairable'],
          'undefined_substitutions':False,'extra_gc_or_icf':False,'strict_final_link_passed':False,'production_elf_published':False,
          'current_object_allocation_fits':True,'complete_firmware_fit_proven':False}
        (HERE/'trajectory-dec9-placement.map').write_text(maptext.replace(str(d),'<temporary>'))
        (HERE/'trajectory-dec9-link-error.log').write_text(result.stderr.replace(str(d),'<temporary>'))
        assert object_path.read_bytes()==object_data
    assert metadata.STOCK.read_bytes()==original
    report={'contract_sha256':CONTRACT_PIN,'fixed_range_capacity_bytes':820,'temporary_three_range_fixture_passed':True,
      'mandatory_bx_lr_stubs_and_neighbors_checked':True,'all_other_original_bytes_preserved':True,'rejected_cases':rejected,
      'whole_dec9_diagnostic':diagnostic,'original_sha256':metadata.PIN,'temporary_artifacts_removed':True,
      'complete_activation_manifest':False,'install_approved':False,'flash_ready':False}
    (HERE/'trajectory-packing-checks.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(report,indent=2))

if __name__=='__main__':main()
