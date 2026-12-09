#!/usr/bin/env python3
"""One strict failed-link map; retain real UNDEFs, never create providers."""
from pathlib import Path
import collections,hashlib,io,json,re,subprocess,sys
from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection

HERE=Path(__file__).resolve().parent;BASE=HERE.parents[2];ROOT=BASE.parents[1]
H=BASE/'runtime-port';LLD=ROOT/'analysis/hid-project/tools/lld/usr/lib/llvm-21/bin/ld.lld'
NUMERIC=H/'placement-binding/numeric-frame-review/staged-build/placement-staged-candidate.o'
MENU=HERE.parent/'build/stock17-step-menu.o'
SCRIPT=BASE/'image-layout/fit-review/placement-coordinator/all-ranges-bb6a/all-ranges.ld'
CONTRACT=BASE/'step-removal-review/calculation-retirement-review/reclaim-contract.json'
REVIEW=CONTRACT.parent/'root-range-review.json'
COMBINED=HERE/'numeric-step-menu-combined.o'
PORTS=['runtime_placement_model','runtime_placement_submit']
REMOVED=('.text.pwn_stock17_menu_next','.text.pwn_stock17_menu_restore')
sha=lambda p:hashlib.sha256(p.read_bytes()).hexdigest()
elf=lambda p:ELFFile(io.BytesIO(p.read_bytes()))
def symbols(path):return list(elf(path).get_section_by_name('.symtab').iter_symbols())
def function_counter(path):return collections.Counter((s.name,s['st_info']['bind'],s['st_info']['type'],s['st_other']['visibility']) for s in symbols(path) if s['st_info']['type']=='STT_FUNC' and s['st_shndx']!='SHN_UNDEF' and s['st_size'])
def allocated(path):return {s.name:s for s in elf(path).iter_sections() if s['sh_flags']&2 and s['sh_size']}
def undef(path):return sorted(s.name for s in symbols(path) if s.name and s['st_shndx']=='SHN_UNDEF')
def allocated_relocations(path):
    e=elf(path);result=[]
    for section in e.iter_sections():
        if not isinstance(section,RelocationSection):continue
        source=e.get_section(section['sh_info'])
        if not source['sh_flags']&2:continue
        table=e.get_section(section['sh_link'])
        for rel in section.iter_relocations():
            s=table.get_symbol(rel['r_info_sym']);index=s['st_shndx'];target=e.get_section(index).name if isinstance(index,int) else index
            result.append((source.name,rel['r_offset'],rel['r_info_type'],s.name,target,s['st_value']))
    return collections.Counter(result)
def command(args):
    result=subprocess.run(list(map(str,args)),capture_output=True,text=True,timeout=60)
    assert result.returncode==0,result.stdout+result.stderr
    return result

def prepare():
    assert sha(NUMERIC)=='50acb1ae35a2ae0033e91b36f4381592a5c6fa15664bd2fd4604606b0541ad34'
    assert sha(MENU)=='40fa82e52c8581e68e0122fcabb17d899461c557d20619a91b4544b5d94d962f'
    assert sha(SCRIPT)=='1a5caa5df9bfb7cd9fddf7da1c193aa0b456eff00019495881843c80979b9392'
    assert sha(CONTRACT)=='f4e3be9b1ac66cbdb0bdd2a1e597245cf6d17b50dda7325d7c97f1257ede5a3e'
    assert sha(REVIEW)=='c75df07bb170dcaf2837cf81e2fabd5fd8368ec9eb93e567023e7923a62d0b00'
    assert undef(NUMERIC)==PORTS
    before=allocated(NUMERIC);names=set(s.name for s in elf(NUMERIC).iter_sections())
    associated=[s for s in names if any(s==prefix+name for name in REMOVED for prefix in ('.ARM.exidx','.rel.ARM.exidx','.rela.ARM.exidx'))]
    assert not associated  # Selected component already discarded onlyCANTUNWIND.
    assert {name:before[name]['sh_size'] for name in REMOVED}=={REMOVED[0]:12,REMOVED[1]:14}
    for section in elf(MENU).iter_sections():
        if section.name.startswith('.ARM.exidx'):
            assert all(int.from_bytes(section.data()[i+4:i+8],'little')==1 for i in range(0,section['sh_size'],8))
    stripped=HERE/'numeric-without-old-menu.o'
    commands=[['/usr/lib/llvm-21/bin/llvm-objcopy',*[f'--remove-section={n}' for n in REMOVED],str(NUMERIC),str(stripped)],
              [str(LLD),'-r','-T',str(H/'component.ld'),str(stripped),str(MENU),'-o',str(COMBINED)]]
    for args in commands:command(args)
    after=allocated(COMBINED)
    assert set(before)==set(after)
    for name,old in before.items():
        if name in REMOVED:continue
        new=after[name]
        assert old['sh_type']==new['sh_type'] and old['sh_size']==new['sh_size'] and old['sh_flags']==new['sh_flags'] and old['sh_addralign']==new['sh_addralign'],name
        if old['sh_type']!='SHT_NOBITS':assert old.data()==new.data(),name
    assert function_counter(NUMERIC)==function_counter(COMBINED) and sum(function_counter(COMBINED).values())==179
    assert undef(COMBINED)==PORTS and elf(COMBINED)['e_type']=='ET_REL'
    assert [after[n]['sh_size'] for n in REMOVED]==[16,18]
    raw=sum(s['sh_size'] for s in after.values() if s['sh_type']!='SHT_NOBITS');assert raw==14795
    text=SCRIPT.read_text()
    old='  .reclaim_a : {\n    *(.text.exit_mode)\n  } > RECLAIM_A :reclaim_a'
    assert text.count(old)==1;text=text.replace(old,'  .reclaim_a : { *(.text.pwn_placement_submitted) } > RECLAIM_A :reclaim_a')
    old='  .callback_e : { *(.text.pwn_placement_prepare) *(.text.pwn_stock17_menu_restore) *(.text.pwn_stock17_menu_next) } > CALLBACK_E :callback_e'
    assert text.count(old)==1;text=text.replace(old,'  .callback_e : { *(.text.pwn_placement_prepare) *(.text.pwn_placement_invalidate) } > CALLBACK_E :callback_e')
    assert text.count('  APPEND (rx)')==1;text=text.replace('  APPEND (rx)','  STEP_X (rx) : ORIGIN = 0x83f118, LENGTH = 0x128\n  STEP_Y (rx) : ORIGIN = 0x83f254, LENGTH = 0x17c\n  APPEND (rx)')
    assert text.count(' flash PT_LOAD FLAGS(5);')==1;text=text.replace(' flash PT_LOAD FLAGS(5);',' step_x PT_LOAD FLAGS(5); step_y PT_LOAD FLAGS(5); flash PT_LOAD FLAGS(5);')
    old='  .text : { *(.text*) }';assert text.count(old)==1
    text=text.replace(old,'  .step_x : { *(.text.exit_mode) *(.text.pwn_stock17_menu_next) *(.text.pwn_stock17_menu_restore) *(.text.pwn_placement_request) *(.text.pwn_placement_preempt) } > STEP_X :step_x\n  .step_y : { *(.text.pwn_placement_command) *(.text.pwn_placement_poll) *(.text.pwn_placement_normal) } > STEP_Y :step_y\n'+old)
    layout=HERE/'strict-failure-map.ld';layout.write_text(text)
    report=dict(numeric_sha256=sha(NUMERIC),menu_sha256=sha(MENU),combined_sha256=sha(COMBINED),combined_raw_flash_bytes=raw,
                removed_exact_sections=list(REMOVED),old_associated_exidx_sections=associated,new_discarded_cantunwind_bytes=16,
                all_nonmenu_allocated_section_bodies_flags_sizes_alignments_unchanged=True,defined_functions_retained=179,
                unbound_ports=PORTS,combine_commands=commands,new_script_sha256=sha(layout),original_script_sha256=sha(SCRIPT),
                contract_sha256=sha(CONTRACT),root_review_sha256=sha(REVIEW),gc_icf_lto_used=False)
    (HERE/'combine.json').write_text(json.dumps(report,indent=2)+'\n')
    return layout,report

def analyze(attempt,combined):
    assert sha(HERE/'strict-failure-map.ld')==combined['new_script_sha256']
    original_relocs=allocated_relocations(NUMERIC)
    assert original_relocs==allocated_relocations(COMBINED) and sum(original_relocs.values())==459
    map_path=HERE/'strict-failure.map';lines=map_path.read_text().splitlines()
    row=re.compile(r'^\s*([0-9a-f]+)\s+([0-9a-f]+)\s+([0-9a-f]+)\s+(\d+)\s+(.*)$')
    rows=[]
    for line in lines:
        m=row.match(line)
        if m:rows.append(dict(vma=int(m[1],16),lma=int(m[2],16),size=int(m[3],16),align=int(m[4]),item=m[5].strip()))
    source=allocated(COMBINED);outputs={};inputs={};function_rows=collections.Counter()
    function_names={s.name for s in symbols(COMBINED) if s['st_info']['type']=='STT_FUNC'}
    for r in rows:
        item=r['item']
        if item.startswith('.') and ' ' not in item:outputs[item]=r
        m=re.match(re.escape(str(COMBINED))+r':\(([^)]+)\)$',item)
        if m:
            assert m[1] not in inputs;inputs[m[1]]=r
        m=re.match(r'<internal>:\((\.rodata\.cst16|\.rodata\.str1\.1)\)$',item)
        if m:
            name=m[1];section=source[name]
            assert name not in inputs and section['sh_flags']&0x10 and not section['sh_flags']&5
            assert section['sh_entsize']==(16 if name=='.rodata.cst16' else 1)
            assert r['size']==section['sh_size']
            inputs[name]=r
        if item in function_names:
            function_rows[(item,r['size'])]+=1
    # Only positive allocated sections are layout evidence. Every input retained.
    assert set(source)<=inputs.keys(),set(source)-inputs.keys()
    for name,section in source.items():
        r=inputs[name];assert r['size']==section['sh_size'] and r['vma']==r['lma']
        assert r['vma']%section['sh_addralign']==0
    script=(HERE/'strict-failure-map.ld').read_text()
    regions={name:(int(start,16),int(length,16)) for name,start,length in re.findall(r'(\w+)\s+\([rw x]+\)\s*:\s*ORIGIN\s*=\s*(0x[0-9a-f]+),\s*LENGTH\s*=\s*(0x[0-9a-f]+)',script)}
    assignment={'.reclaim_a':'RECLAIM_A','.reclaim_b':'RECLAIM_B','.reclaim_c':'RECLAIM_C','.reclaim_d':'RECLAIM_D',
        '.callback_e':'CALLBACK_E','.callback_f':'CALLBACK_F','.callback_g':'CALLBACK_G',
        '.sender_h':'SENDER_H','.sender_i':'SENDER_I','.sender_j':'SENDER_J','.sender_k':'SENDER_K','.sender_l':'SENDER_L',
        '.step_x':'STEP_X','.step_y':'STEP_Y','.text':'APPEND','.rodata.cst16':'APPEND','.rodata.str1.1':'APPEND','.rodata':'APPEND','.bss.pwn_event_queue':'PRIVATE'}
    placements={}
    for name,region in assignment.items():
        r=outputs[name];start,length=regions[region];assert start<=r['vma'] and r['vma']+r['size']<=start+length,(name,r,region)
        placements[name]=dict(start=hex(r['vma']),size=r['size'],end_exclusive=hex(r['vma']+r['size']),region=region,region_end_exclusive=hex(start+length))
    assert len(placements)==19
    assert {n:s['sh_size'] for n,s in source.items() if s['sh_flags']&1}=={'.bss.pwn_event_queue':600}
    assert '.forbidden' not in outputs or outputs['.forbidden']['size']==0
    addressed={n for n,r in outputs.items() if r['size'] and any(a<=r['vma']<a+length for a,length in regions.values())}
    assert addressed==set(placements),addressed^set(placements)
    ordered=sorted((int(x['start'],16),int(x['end_exclusive'],16),n) for n,x in placements.items() if x['size'])
    assert all(a[1]<=b[0] for a,b in zip(ordered,ordered[1:])),ordered
    assert inputs['.bss.pwn_event_queue']['vma']==0x20e87c and inputs['.bss.pwn_event_queue']['size']==600
    funcs=[s for s in symbols(COMBINED) if s['st_info']['type']=='STT_FUNC' and s['st_shndx']!='SHN_UNDEF' and s['st_size']]
    assert len(funcs)==179
    expected=collections.Counter((s.name,s['st_size']) for s in funcs)
    assert function_rows==expected,(function_rows-expected,expected-function_rows)
    elf_source=elf(COMBINED);function_map=[]
    for s in funcs:
        section=elf_source.get_section(s['st_shndx']);base=inputs[section.name]['vma'];address=base+(s['st_value']&~1)
        assert any(r['item']==s.name and r['vma']==address+1 and r['size']==s['st_size'] for r in rows),s.name
        function_map.append(dict(name=s.name,address=hex(address+1),code_start=hex(address),size=s['st_size'],input_section=section.name))
    original=(ROOT/'firmware/original/R11C_1304/RT11C_1.00.17_251215.bin').read_bytes();assert hashlib.sha256(original).hexdigest()=='2d0f480efde36a17bdd1896020fff2a4f2b3105da72077b1d0b9664a29aaf1c2'
    contract=json.loads(CONTRACT.read_text());review=json.loads(REVIEW.read_text());assert review['allowed_use']=='isolated offline packing only' and review['root_reviewed_raw_bytes']==676
    protected=[]
    for prefix in contract['required_retained_prefixes']:
        a=int(prefix['address'],16);n=prefix['bytes'];assert original[a-0x825fb0:a-0x825fb0+n].hex()==prefix['expected'];protected.append((a,a+n,'calculation retained prefix'))
    for r in contract['potential_overwrite_ranges']:
        a=int(r['start'],16);z=int(r['end_exclusive'],16);assert z-a==r['bytes'] and hashlib.sha256(original[a-0x825fb0:z-0x825fb0]).hexdigest()==r['sha256']
    for kind,pin in [('callback','646120049a50a3a71b128f11183e027c1e34c1b73bcbda434a8ff90e032fa894'),('sender','87d716ab89ba31a74e21de6556c37fb8fd69030ee8ef148988959907bd971063')]:
        path=BASE/f'legacy-hid-retirement/{kind}-reclaim-review/{kind}-contract.json';assert sha(path)==pin;c=json.loads(path.read_text())
        for guard in c['unchanged_neighbor_guards']+c['required_disable_patches']:
            a=int(guard['address'],16);expected=bytes.fromhex(guard['expected']);assert original[a-0x825fb0:a-0x825fb0+len(expected)]==expected
            protected.append((a,a+len(bytes.fromhex(guard.get('replacement',guard['expected']))),'legacy entry/neighbor'))
        for r in c['overwrite_ranges']:
            a=int(r['start'],16);z=int(r['end_exclusive'],16);assert hashlib.sha256(original[a-0x825fb0:z-0x825fb0]).hexdigest()==r['sha256']
    protected += [(0x838648,0x83864a,'trajectory entry'),(0x8386be,0x8386c0,'trajectory entry'),(0x83a934,0x83a964,'generic sender'),(0x83a964,0x83a968,'registration refusal'),(0x83a9a8,0x83a9c8,'custom keyboard neighbor'),(0x845e2c,0x845e38,'retained callbacks')]
    for a,z,name in ordered:
        if name=='.bss.pwn_event_queue':continue
        assert all(not(a<pz and z>pa) for pa,pz,label in protected),(name,a,z)
    required=json.loads((H/'placement-binding/numeric-frame-review/checks.json').read_text());roots=required['roots'];stages=required['staging_exports']
    assert len(roots)==27 and len(stages)==2 and set(roots+stages)<={f['name'] for f in function_map}
    pins=json.loads((H/'release-status.json').read_text())['sources_sha256'];assert len(pins)==195 and all(sha(ROOT/n)==v for n,v in pins.items())
    assert undef(COMBINED)==PORTS and attempt['returncode']!=0 and not (HERE/'strict-output-must-not-exist.elf').exists()
    errors=re.findall(r'undefined symbol: (\w+)',attempt['stderr']);assert sorted(errors)==PORTS,attempt['stderr']
    assert 'overflow' not in attempt['stderr'].lower() and 'will not fit' not in attempt['stderr'].lower()
    append_end=max(int(p['end_exclusive'],16) for p in placements.values() if p['region']=='APPEND');round_end=(append_end+3)&~3
    report=dict(combined=combined,strict_attempt=attempt,placements=placements,mapped_function_count=179,function_map=function_map,roots=roots,staging_exports=stages,
                queue_address='0x20e87c',queue_bytes=600,protected_ranges_checked=[dict(start=hex(a),end_exclusive=hex(z),reason=n) for a,z,n in protected],
                append_end_exclusive=hex(append_end),append_rounded_headroom_bytes=0x84a000-round_end,unbound_ports=PORTS,
                present_section_map_bounds_checked=True,relocations_or_backend_cost_or_final_fit_validated=False,executable_created=False,
                source_image_prefixes_modified=False,canonical195_inputs_unchanged=True,production_selected=False,serializer_invoked=False,flash_ready=False,
                allocated_relocations_preserved_exact_normalized_count=459,
                failure_map_sha256=sha(map_path),checker_sha256=sha(Path(__file__)))
    (HERE/'strict-map-checks.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps({k:report[k] for k in ['append_end_exclusive','append_rounded_headroom_bytes','mapped_function_count','unbound_ports','present_section_map_bounds_checked','executable_created','flash_ready']},indent=2))

def main():
    marker=HERE/'strict-attempt.json'
    if marker.exists():
        attempt=json.loads(marker.read_text());combined=json.loads((HERE/'combine.json').read_text());assert sha(COMBINED)==combined['combined_sha256']
    else:
        layout,combined=prepare()
        args=[str(LLD),'--no-undefined','--fatal-warnings','--orphan-handling=error','--sort-section=alignment','-T',str(layout),'-Map='+str(HERE/'strict-failure.map'),str(COMBINED),'-o',str(HERE/'strict-output-must-not-exist.elf')]
        attempt=dict(placement_attempt=3,command=args,started=True,no_fake_definitions=True,missing_ports_preserved=PORTS)
        marker.write_text(json.dumps(attempt,indent=2)+'\n')
        result=subprocess.run(args,capture_output=True,text=True,timeout=60);attempt.update(returncode=result.returncode,stdout=result.stdout,stderr=result.stderr)
        marker.write_text(json.dumps(attempt,indent=2)+'\n')
    analyze(attempt,combined)
if __name__=='__main__':main()
