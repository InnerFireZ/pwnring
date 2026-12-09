#!/usr/bin/env python3
"""Menu/heart hooks with four fixed ranges: strict rejects and actual qualified placement.

No OTA is written. Root-authorized offline ELF snapshots remain separate from
Android assets and can be reused by the runtime worker's final boot checks.
"""
from pathlib import Path
import hashlib,io,json,re,shutil,struct,subprocess,tempfile
from unittest.mock import patch
from elftools.elf.elffile import ELFFile
import assemble_current,link_current,metadata,reviewed_patches,validate_elf
from check_link_current import ASSEMBLY
HERE=Path(__file__).resolve().parent
CONTRACT=HERE.parent/'legacy-hid-retirement/retirement-contract.json'
CONTRACT_PIN='f1da2f8127b665902f46bb454106317a9abf2ae3d9c8fbf83a8e217d0a9c2f27'
CANDIDATE=HERE.parent/'runtime-port/menu-provider-integration/r11c-input-providers-candidate-m0.o'
CANDIDATE_PIN='64e090b50153fba75b661223cd2564c185d3a25eb7fe5c37b653edeb8898c02b'
LO,HI=0x845a00,0x845e2c
def run(command):
    p=subprocess.run(list(map(str,command)),capture_output=True,text=True,timeout=60)
    if p.returncode:raise ValueError(p.stderr)
    return p.stdout
def reseal(image):
    value=bytearray(image);struct.pack_into('<H',value,0x56,metadata.crc16(value[0x450:]));struct.pack_into('<I',value,12,sum(value[80:])&0xffffffff);return bytes(value)

def main():
    original=metadata.STOCK.read_bytes();assert hashlib.sha256(original).hexdigest()==metadata.PIN
    content=CONTRACT.read_bytes();assert hashlib.sha256(content).hexdigest()==CONTRACT_PIN
    contract=json.loads(content);r=contract['overwrite_ranges'][0]
    assert validate_elf.RECLAIMED_RANGES[-1]==(LO,HI,r['sha256'])
    assert sum(b-a for a,b,_ in validate_elf.RECLAIMED_RANGES)==1888
    assert (0x83a964,'3eb51549','ff207047') in [(a,b,c) for a,b,c,_ in reviewed_patches.FIXED_PATCHES]
    rejected=[]
    def reject(name,action):
        try:action()
        except ValueError:rejected.append(name)
        else:raise AssertionError('Accepted '+name)
    with tempfile.TemporaryDirectory(prefix='r11c-legacy-pack-',dir='/tmp') as directory:
        work=Path(directory)
        def fixture(kind='valid'):
            text=ASSEMBLY
            service='pwn_stock17_services_initialize'
            for name in sorted({n for _,_,n in reviewed_patches.CALLS}-{'pwn_stock17_ram_initialize'}):
                section='.text.orbit_runtime_state' if name==service else '.text'
                text+=f'\n.section {section},"ax",%progbits\n.balign 4\n'
                if name==service and kind=='middle':
                    text+=' .thumb_func\nservice_base:\n bl service_base\n.global '+name+'\n.type '+name+',%function\n.thumb_set '+name+',service_base+2\n.size '+name+',2\n';continue
                body='.word 0x47704770' if name==service and kind=='literal' else 'nop\n bx lr'
                text+=f'.global {name}\n.type {name},%function\n.thumb_func\n{name}:\n {body}\n.size {name},.-{name}\n'
            for section,name in [('exit_mode','fixture_a'),('orbit_device_execution_indicator','fixture_b'),('orbit_hid_valid','fixture_c')]:
                text+=f'\n.section .text.{section},"ax",%progbits\n.balign 4\n.global {name}\n.type {name},%function\n.thumb_func\n{name}:\n nop\n bx lr\n.size {name},.-{name}\n'
            source=work/(kind+'.s');obj=work/(kind+'.o');out=work/(kind+'.elf');source.write_text(text)
            run([shutil.which('clang'),'--target=arm-none-eabi','-mcpu=cortex-m0plus','-mthumb','-c',source,'-o',obj])
            link_current.link(obj,out);return out.read_bytes()
        valid=fixture();elf=ELFFile(io.BytesIO(valid));image,assembled=assemble_current.assemble(valid)
        assert assemble_current.verify(image,valid)==assembled
        assert assembled['native_patch_sites']==23 and assembled['legacy_hid_service_retired'] and len(assembled['reclaimed_sections'])==4
        assert assembled['heart_menu_hooks_patched'] and assembled['manual_heart_request_hook_patched']
        plan=reviewed_patches.from_bytes(valid)
        assert len(reviewed_patches.CALLS)==15 and len(plan['reviewed_patches'])==23
        for guard in contract['unchanged_neighbor_guards']:
            at=int(guard['address'],16)-0x825fb0;expected=bytes.fromhex(guard['expected'])
            assert original[at:at+len(expected)]==image[at:at+len(expected)]==expected
        assert validate_elf.flash_range(LO,HI) and not validate_elf.flash_range(LO-2,HI) and not validate_elf.flash_range(LO,HI+2)
        assert not validate_elf.flash_range(0x845680,HI) and not validate_elf.flash_range(HI,HI+12)
        reject('legacy_range_literal_hook',lambda:reviewed_patches.from_bytes(fixture('literal')))
        reject('legacy_range_middle_instruction_hook',lambda:reviewed_patches.from_bytes(fixture('middle')))
        sections=list(elf.iter_sections());ix=next(i for i,s in enumerate(sections) if s.name=='.reclaim_d');s=sections[ix]
        for name,field,value in [('legacy_underflow',12,LO-4),('legacy_callback_overlap',12,HI-2),('legacy_writable',8,7),('legacy_bad_alignment',32,3)]:
            bad=bytearray(valid);struct.pack_into('<I',bad,elf['e_shoff']+ix*elf['e_shentsize']+field,value)
            reject(name,lambda bad=bad:validate_elf.validate_bytes(bytes(bad)))
        bad=bytearray(valid);bad[s['sh_offset']:s['sh_offset']+4]=bytes.fromhex('40f20100')
        reject('legacy_thumb2',lambda:validate_elf.validate_bytes(bytes(bad)))
        for name,address in [('missing_legacy_stub',0x83a964),('changed_battery_callback',0x8459fc),('changed_old_read_callback',HI),('unused_legacy_byte',HI-1),
                             ('missing_menu_next',0x83b224),('missing_menu_restore',0x83b24e),('wrong_cold_menu_default',0x83b2a6),('missing_manual_heart_gate',0x82b400)]:
            bad=bytearray(image);bad[address-0x825fb0]^=1;bad=reseal(bad)
            reject(name,lambda bad=bad:assemble_current.verify(bad,valid))
        for name,replacement in [('omitted_legacy_disable',None),('legacy_wrong_return','00207047')]:
            wrong=dict(plan);wrong['reviewed_patches']=[dict(p) for p in plan['reviewed_patches'] if replacement is not None or p['address']!='0x83a964']
            for p in wrong['reviewed_patches']:
                if p['address']=='0x83a964':p['replacement']=replacement
            with patch.object(assemble_current.reviewed_patches,'from_bytes',return_value=wrong):
                reject(name,lambda:assemble_current.assemble(valid))
        for name,address in [('omitted_cold_menu_default','0x83b2a6'),('omitted_menu_next','0x83b224'),('omitted_heart_request_gate','0x82b400')]:
            wrong=dict(plan);wrong['reviewed_patches']=[dict(p) for p in plan['reviewed_patches'] if p['address']!=address]
            with patch.object(assemble_current.reviewed_patches,'from_bytes',return_value=wrong):
                reject(name,lambda:assemble_current.assemble(valid))
        changed=bytearray(original);changed[LO-0x825fb0]^=1;corrupt=work/'corrupt-stock-input';corrupt.write_bytes(changed)
        with patch.object(validate_elf,'STOCK',corrupt),patch.object(validate_elf,'STOCK_PIN',hashlib.sha256(changed).hexdigest()):
            reject('legacy_original_subrange_pin',lambda:validate_elf.validate_bytes(valid))

        # Actual fully qualified combined object: no substitutions, extra GC or ICF.
        candidate=CANDIDATE.read_bytes();assert hashlib.sha256(candidate).hexdigest()==CANDIDATE_PIN
        qualification=json.loads((CANDIDATE.parent/'qualification.json').read_text());assert qualification['candidate_object_sha256']==CANDIDATE_PIN
        source=ELFFile(io.BytesIO(candidate))
        assert not [s.name for s in source.get_section_by_name('.symtab').iter_symbols() if s.name and s['st_shndx']=='SHN_UNDEF']
        snapshot=work/'actual.o';snapshot.write_bytes(candidate);output=work/'actual.elf';mapfile=work/'actual.map'
        command=[link_current.LLD,'--no-undefined','--fatal-warnings','--orphan-handling=error','--sort-section=alignment',
                 '-T',HERE/'current-ring.ld','-Map='+str(mapfile),snapshot,'-o',output]
        run(command);packed=output.read_bytes();validation=validate_elf.validate_bytes(packed)
        final=ELFFile(io.BytesIO(packed));symbols={s.name:s for s in final.get_section_by_name('.symtab').iter_symbols() if s.name}
        indices={s.name:i for i,s in enumerate(final.iter_sections())}
        assert final.get_section_by_name('.rodata.cst16')['sh_entsize']==16
        assert final.get_section_by_name('.rodata.str1.1')['sh_entsize']==1
        for name,section,field,value in [
            ('constant_merge_writable','.rodata.cst16',8,0x13),
            ('constant_merge_executable','.rodata.cst16',8,0x16),
            ('constant_merge_zero_entry','.rodata.cst16',36,0),
            ('constant_merge_wrong_entry','.rodata.cst16',36,8),
            ('constant_merge_partial_entry','.rodata.cst16',20,15),
            ('string_merge_zero_entry','.rodata.str1.1',36,0),
            ('string_merge_wrong_flags','.rodata.str1.1',8,0x12),
            ('mixed_plain_rodata_merge_flags','.rodata',8,0x32),
            ('merge_tls_flag','.rodata.cst16',8,0x412)]:
            bad=bytearray(packed);struct.pack_into('<I',bad,final['e_shoff']+indices[section]*final['e_shentsize']+field,value)
            reject(name,lambda bad=bad:validate_elf.validate_bytes(bytes(bad)))
        strings=final.get_section_by_name('.rodata.str1.1');bad=bytearray(packed)
        bad[strings['sh_offset']+strings['sh_size']-1]=0x41
        reject('string_merge_not_terminated',lambda:validate_elf.validate_bytes(bytes(bad)))
        required=qualification['roots']+qualification['staging_exports'];assert len(qualification['roots'])==27
        assert all(n in symbols and symbols[n]['st_info']['type']=='STT_FUNC' and symbols[n]['st_value']&1 for n in required)
        globals_={s.name for s in source.get_section_by_name('.symtab').iter_symbols() if s.name and s['st_info']['type']=='STT_FUNC' and s['st_info']['bind']=='STB_GLOBAL'}
        assert globals_<=set(symbols)
        inputs={s.name:s for s in source.iter_sections() if s['sh_flags']&2 and s['sh_type']!='SHT_NOBITS' and s['sh_size']}
        rows=[];maptext=mapfile.read_text()
        for line in maptext.splitlines():
            m=re.fullmatch(r'\s*([0-9a-f]+)\s+([0-9a-f]+)\s+([0-9a-f]+)\s+(\d+)\s+(.+?)\s*',line)
            if not m:continue
            part=re.search(r':\(([^)]+)\)$',m[5])
            if part and part[1] in inputs:
                address,size=int(m[1],16),int(m[3],16);original_section=inputs[part[1]]
                assert size==original_section['sh_size'] and address%original_section['sh_addralign']==0
                assert validate_elf.flash_range(address,address+size)
                rows.append(dict(name=part[1],address=hex(address),bytes=size))
        assert len(rows)==len(inputs) and {r['name'] for r in rows}==set(inputs)
        assert sum(r['bytes'] for r in rows)==13419
        allocated={s.name:dict(start=int(s['sh_addr']),bytes=int(s['sh_size']),end_exclusive=int(s['sh_addr'])+int(s['sh_size']))
                   for s in final.iter_sections() if s['sh_flags']&2 and s['sh_size']}
        end=max(allocated[n]['end_exclusive'] for n in ('.text','.rodata'));rounded=(end+3)&~3
        assert rounded<=0x84a000
        actual_image,actual_assembly=assemble_current.assemble(packed)
        assert assemble_current.verify(actual_image,packed)==actual_assembly
        assert actual_assembly['native_patch_sites']==23 and actual_assembly['legacy_hid_service_retired']
        assert not actual_assembly['complete_activation_manifest'] and not actual_assembly['install_approved']
        assert metadata.crc16(actual_image[0x450:])==struct.unpack_from('<H',actual_image,0x56)[0]
        for guard in contract['unchanged_neighbor_guards']:
            at=int(guard['address'],16)-0x825fb0;value=bytes.fromhex(guard['expected']);assert actual_image[at:at+len(value)]==value
        owned=Path(tempfile.mkdtemp(prefix='pwnring-packed-64e0-',dir='/tmp'));retained=owned/'offline-runtime.elf';retained.write_bytes(packed)
        assert CANDIDATE.read_bytes()==candidate and metadata.STOCK.read_bytes()==original
        stable=HERE/'offline-candidates/menu-heart-64e090b5.elf';stable.parent.mkdir(exist_ok=True)
        with tempfile.NamedTemporaryFile(prefix='.offline-',dir=stable.parent,delete=False) as handle:
            temporary=Path(handle.name);handle.write(packed)
        try:temporary.replace(stable)
        finally:temporary.unlink(missing_ok=True)
        placement=dict(object_sha256=CANDIDATE_PIN,elf_sha256=hashlib.sha256(packed).hexdigest(),offline_elf_path=str(stable),temporary_elf_path=str(retained),
            input_flash_sections_retained=len(rows),input_flash_bytes_retained=13419,global_function_exports_retained=len(globals_),
            production_roots_retained=qualification['roots'],staging_exports_retained=qualification['staging_exports'],
            actual_link_map_sections=allocated,reclaim_bytes_actually_selected=sum(v['bytes'] for k,v in allocated.items() if k.startswith('.reclaim_')),
            append_span_bytes=end-0x8471cc,append_span_rounded4=rounded-0x8471cc,append_headroom_bytes=0x84a000-rounded,
            strict_final_link_passed=True,undefined_symbols=[],undefined_substitutions=False,extra_gc_or_icf=False,
            elf_validation=validation,pure_assembly=actual_assembly,firmware_package_written=False,
            notification_publisher_installed=False,pairable_completion_installed=False,install_approved=False,flash_ready=False)
        (HERE/'menu-heart-candidate-placement.map').write_text(maptext.replace(str(work),'<temporary>'))
        (HERE/'menu-heart-candidate-placement.json').write_text(json.dumps(placement,indent=2)+'\n')
        assert CANDIDATE.read_bytes()==candidate
    assert metadata.STOCK.read_bytes()==original
    report=dict(contract_sha256=CONTRACT_PIN,total_fixed_reclaim_capacity=1888,four_range_temporary_fixture=True,
        retirement_stub_and_callback_neighbors_checked=True,rejected_cases=rejected,actual_candidate=placement,
        production_selection_changed=False,firmware_package_written=False,install_approved=False,flash_ready=False)
    (HERE/'menu-heart-packing-checks.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(dict(fixture_rejects=len(rejected),raw=13419,reclaim_used=placement['reclaim_bytes_actually_selected'],
        append_headroom=placement['append_headroom_bytes'],elf=str(stable),elf_sha=placement['elf_sha256'],flash_ready=False),indent=2))
if __name__=='__main__':main()
