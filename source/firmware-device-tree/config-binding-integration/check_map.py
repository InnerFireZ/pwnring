#!/usr/bin/env python3
"""One new-group strict failed-link map. No executable or missing-provider substitution."""
import collections,hashlib,importlib.util,json,re,subprocess
from pathlib import Path
spec=importlib.util.spec_from_file_location('integration',Path(__file__).with_name('check_integration.py'));m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
HERE=m.HERE; BASE=m.BASE; ROOT=m.ROOT; H=m.H; old=m.old; sha=m.sha; elf=m.elf; allocated=m.allocated; symbols=m.symbols
RAW=(ROOT/'firmware/original/R11C_1304/RT11C_1.00.17_251215.bin').read_bytes();BIAS=0x825fb0
get=lambda a,n:RAW[a-BIAS:a-BIAS+n]

def preflight():
    assert hashlib.sha256(RAW).hexdigest()=='2d0f480efde36a17bdd1896020fff2a4f2b3105da72077b1d0b9664a29aaf1c2'
    combine=json.loads((HERE/'combine-checks.json').read_text());assert sha(m.COMBINED)==combine['combined_sha256']
    assert m.undef(m.COMBINED)==m.PORTS
    pins=json.loads((H/'release-status.json').read_text())['sources_sha256'];assert len(pins)==195 and all(sha(ROOT/n)==v for n,v in pins.items())
    calc=BASE/'step-removal-review/calculation-retirement-review'
    reviews=[(calc/'reclaim-contract.json','f4e3be9b1ac66cbdb0bdd2a1e597245cf6d17b50dda7325d7c97f1257ede5a3e'),
             (calc/'root-range-review.json','c75df07bb170dcaf2837cf81e2fabd5fd8368ec9eb93e567023e7923a62d0b00'),
             (calc/'emitter-leaf-review/root-range-review.json','fc1fffe7597fc969cc99f40dd0ea45c34bb156f4410b19ad29cf01e165e2df76'),
             (calc/'profile-producer-review/root-range-review.json',None)]
    protected=[(int(r['start'],16),int(r['end_exclusive'],16),r['reason']) for r in json.loads((m.OLD/'strict-map-checks.json').read_text())['protected_ranges_checked']]
    retire=[];reviewpins={}
    for p,pin in reviews:
        if pin:assert sha(p)==pin
        reviewpins[str(p.relative_to(ROOT))]=sha(p)
        c=json.loads(p.read_text())
        for r in c.get('ranges',c.get('potential_overwrite_ranges',[])):
            a,z=int(r['start'],16),int(r['end_exclusive'],16);assert z-a==r['bytes'] and hashlib.sha256(get(a,z-a)).hexdigest()==r['sha256']
        for k in ['required_retained_prefixes','mandatory_entry_patches','mandatory_patches','retained_neighbor_guards','neighbor_guards','unclaimed_alignment_bytes_preserved']:
            for r in c.get(k,[]):
                a=int(r['address'],16);expected=bytes.fromhex(r.get('expected',r.get('bytes','')));assert get(a,len(expected))==expected,(p,k,r)
                protected.append((a,a+len(expected),k))
                if 'replacement' in r:retire.append(dict(address=hex(a),expected=expected.hex(),replacement=r['replacement'],source_review=str(p.relative_to(ROOT))))
                if 'alignment_gap_unchanged' in r:
                    gap=bytes.fromhex(r['alignment_gap_unchanged']);assert get(a+len(expected),len(gap))==gap;protected.append((a+len(expected),a+len(expected)+len(gap),'alignment gap'))
    # Original callback/sender guards remain required even though their code is reused.
    for kind,pin in [('callback','646120049a50a3a71b128f11183e027c1e34c1b73bcbda434a8ff90e032fa894'),('sender','87d716ab89ba31a74e21de6556c37fb8fd69030ee8ef148988959907bd971063')]:
        p=BASE/f'legacy-hid-retirement/{kind}-reclaim-review/{kind}-contract.json';assert sha(p)==pin
        c=json.loads(p.read_text());reviewpins[str(p.relative_to(ROOT))]=sha(p)
        for r in c['unchanged_neighbor_guards']+c['required_disable_patches']:
            a=int(r['address'],16);b=bytes.fromhex(r['expected']);assert get(a,len(b))==b
        for r in c['overwrite_ranges']:
            a,z=int(r['start'],16),int(r['end_exclusive'],16);assert hashlib.sha256(get(a,z-a)).hexdigest()==r['sha256']
    return combine,protected,retire,reviewpins

def rows():
    result=[];pattern=re.compile(r'^\s*([0-9a-f]+)\s+([0-9a-f]+)\s+([0-9a-f]+)\s+(\d+)\s+(.*)$')
    for line in (HERE/'strict-failure.map').read_text().splitlines():
        r=pattern.match(line)
        if r:result.append(dict(vma=int(r[1],16),lma=int(r[2],16),size=int(r[3],16),align=int(r[4]),item=r[5].strip()))
    return result

def analyze(combine,protected,retire,reviewpins,attempt):
    assert attempt['returncode']!=0 and sorted(re.findall(r'undefined symbol: (\w+)',attempt['stderr']))==m.PORTS
    assert not (HERE/'must-not-exist.elf').exists()
    assert not any(x in attempt['stderr'].lower() for x in ['overflow','will not fit','out of range'])
    script=(HERE/'strict-configuration.ld').read_text();regions={n:(int(a,16),int(z,16)) for n,a,z in re.findall(r'(\w+)\s+\([rwx ]+\)\s*:\s*ORIGIN\s*=\s*(0x[0-9a-f]+),\s*LENGTH\s*=\s*(0x[0-9a-f]+)',script)}
    rr=rows();source=allocated(m.COMBINED);inputs={};outputs={}
    for r in rr:
        item=r['item']
        if item.startswith('.') and ' ' not in item:outputs[item]=r
        match=re.match(re.escape(str(m.COMBINED))+r':\(([^)]+)\)$',item)
        if match:assert match[1] not in inputs;inputs[match[1]]=r
        match=re.match(r'<internal>:\((\.rodata\.cst16|\.rodata\.str1\.1)\)$',item)
        if match:
            n=match[1];assert n not in inputs and source[n]['sh_entsize']==(16 if n.endswith('cst16') else 1);inputs[n]=r
    assert set(source)<=inputs.keys(),set(source)-inputs.keys()
    for n,s in source.items():assert inputs[n]['size']==s['sh_size'] and inputs[n]['vma']%s['sh_addralign']==0,n
    assignment={'.'+n.lower():n for n in ['RECLAIM_A','RECLAIM_B','RECLAIM_C','RECLAIM_D','CALLBACK_E','CALLBACK_G','SENDER_H','SENDER_I','SENDER_J','SENDER_K','SENDER_L','STEP_X','STEP_Y','CFG_OWNER','CFG_BEGIN','CFG_BOOT']}
    assignment.update({n:'CALLBACK_F' for n in ['.cfg_scalar_veneer','.cfg_bulk_veneer','.cfg_bulk_proxy','.cfg_commit']})
    assignment.update({n:'APPEND' for n in ['.text','.rodata.cst16','.rodata.str1.1','.rodata']});assignment.update({'.bss.pwn_event_queue':'PRIVATE','.bss.cfg_revision':'PRIVATE'})
    placements={}
    for n,reg in assignment.items():
        r=outputs[n];a,length=regions[reg];assert a<=r['vma'] and r['vma']+r['size']<=a+length,(n,r,reg)
        placements[n]=dict(start=hex(r['vma']),bytes=r['size'],end_exclusive=hex(r['vma']+r['size']),region=reg)
    actual={n for n,r in outputs.items() if r['size'] and any(a<=r['vma']<a+l for a,l in regions.values())};assert actual==set(placements)
    ordered=sorted((int(p['start'],16),int(p['end_exclusive'],16),n) for n,p in placements.items());assert all(a[1]<=b[0] for a,b in zip(ordered,ordered[1:])),ordered
    assert '.forbidden' not in outputs or outputs['.forbidden']['size']==0
    for a,z,n in ordered:
        if n.startswith('.bss.'):continue
        assert all(not (a<pz and z>pa) for pa,pz,_ in protected),(n,a,z)
    fn=[s for s in symbols(m.COMBINED) if s['st_info']['type']=='STT_FUNC' and s['st_shndx']!='SHN_UNDEF' and s['st_size']];assert len(fn)==190
    expected=collections.Counter((s.name,s['st_size']) for s in fn);actual=collections.Counter((r['item'],r['size']) for r in rr if r['item'] in {s.name for s in fn});assert actual==expected
    e=elf(m.COMBINED);fm=[]
    for s in fn:
        n=e.get_section(s['st_shndx']).name;a=inputs[n]['vma']+(s['st_value']&~1)
        assert any(r['item']==s.name and r['vma']==a+1 and r['size']==s['st_size'] for r in rr),s.name
        fm.append(dict(name=s.name,address=hex(a+1),size=s['st_size'],section=n))
    addresses={r['name']:int(r['address'],16) for r in fm}
    assert inputs['.bss.pwn_event_queue']['vma']==0x20e87c and inputs['.bss.pwn_event_queue']['size']==600
    assert inputs['.bss.UNBOUND_pwn_cfg_revision_state']['vma']==0x20eb64 and inputs['.bss.UNBOUND_pwn_cfg_revision_state']['size']==8
    assert inputs['.text.pwn_cfg_scalar12_veneer']['vma']==0x83a84c
    assert inputs['.text.pwn_cfg_bulk_veneer']['vma']==0x83a854
    assert inputs['.text.pwn_cfg_bulk_original_proxy']['vma']==0x83a85c
    assert source['.text.pwn_cfg_bulk_original_proxy'].data().hex()=='10b517e3'
    def branch16(a,target):
        d=target-(a+4);assert d%2==0 and -2048<=d<=2046;return (0xe000|((d//2)&0x7ff)).to_bytes(2,'little').hex()
    assert 0x83a85e+4+((0xe317&0x7ff)<<1)==0x83ae90
    routes=[dict(address='0x83ae1e',expected=get(0x83ae1e,2).hex(),kind='B16',target_symbol='pwn_cfg_scalar12_veneer',target='0x83a84c',replacement=branch16(0x83ae1e,0x83a84c)),
      dict(address='0x83ae8e',expected='10b5',kind='B16',target_symbol='pwn_cfg_bulk_veneer',target='0x83a854',replacement=branch16(0x83ae8e,0x83a854)),
      dict(address='0x8272b0',expected=get(0x8272b0,4).hex(),kind='symbolic_BL',target_symbol='pwn_cfg_defaults_write',target=hex(addresses['pwn_cfg_defaults_write'])),
      dict(address='0x826708',expected=get(0x826708,4).hex(),kind='symbolic_BL',target_symbol='pwn_stock17_ram_initialize',target=hex(addresses['pwn_stock17_ram_initialize']))]
    assert routes[0]['replacement']=='15e5'
    # Decode the supplied original BL targets and bound the replacement reach.
    for r,original in [(routes[2],0x83b29e),(routes[3],0x826450)]:
        a=int(r['address'],16);data=bytes.fromhex(r['expected']);hi=int.from_bytes(data[:2],'little')&0x7ff;lo=int.from_bytes(data[2:],'little')&0x7ff;d=(hi<<12)|(lo<<1);d=d-(1<<23) if d&(1<<22) else d
        assert a+4+d==original,(r,hex(a+4+d));new=(int(r['target'],16)&~1)-(a+4);assert new%2==0 and -(1<<22)<=new<(1<<22)
    for r in routes:assert get(int(r['address'],16),len(bytes.fromhex(r['expected']))).hex()==r['expected']
    oldchecks=json.loads((m.OLD/'strict-map-checks.json').read_text());roots=oldchecks['roots'];stages=oldchecks['staging_exports'];assert len(roots)==27 and len(stages)==2 and set(roots+stages)<=addresses.keys()
    end=max(int(p['end_exclusive'],16) for p in placements.values() if p['region']=='APPEND');head=0x84a000-((end+3)&~3)
    report=dict(combine=combine,attempt=attempt,placements=placements,function_map=fm,retained_functions=190,roots=roots,staging_exports=stages,
      append_end_exclusive=hex(end),append_rounded_headroom_bytes=head,undefined_ports=m.PORTS,review_pins=reviewpins,retirement_patch_metadata=retire,
      configuration_route_metadata=routes,patches_applied=False,private_used_bytes=2876,private_remaining_bytes=148,queue_address='0x20e87c',queue_bytes=600,
      real_revision_storage_address='0x20eb64',real_revision_storage_bytes=8,all_present_allocations_bound_nonoverlapping=True,
      original_nonboot_sections_unchanged=True,canonical195_inputs_unchanged=True,relocations_finally_validated=False,absent_backend_cost_included=False,
      executable_created=False,firmware_fit_proved=False,production_selected=False,serializer_invoked=False,flash_ready=False,
      map_sha256=sha(HERE/'strict-failure.map'),checker_sha256=sha(Path(__file__)))
    (HERE/'map-checks.json').write_text(json.dumps(report,indent=2)+'\n')
    (HERE/'symbolic-patches.json').write_text(json.dumps(dict(original_sha256=hashlib.sha256(RAW).hexdigest(),configuration_routes=routes,retirement=retire,applied=False,flash_ready=False),indent=2)+'\n')
    print(json.dumps({k:report[k] for k in ['retained_functions','append_end_exclusive','append_rounded_headroom_bytes','undefined_ports','private_remaining_bytes','executable_created','firmware_fit_proved']},indent=2))

def main():
    combine,protected,retire,reviewpins=preflight();marker=HERE/'strict-attempt.json'
    if marker.exists():attempt=json.loads(marker.read_text())
    else:
        args=[str(m.LLD),'--no-undefined','--fatal-warnings','--orphan-handling=error','--sort-section=alignment','-T',str(HERE/'strict-configuration.ld'),'-Map='+str(HERE/'strict-failure.map'),str(m.COMBINED),'-o',str(HERE/'must-not-exist.elf')]
        attempt=dict(group='new configuration binding integration',attempt=1,command=args,script_sha256=sha(HERE/'strict-configuration.ld'),object_sha256=sha(m.COMBINED),started=True,no_fake_definitions=True)
        marker.write_text(json.dumps(attempt,indent=2)+'\n');r=subprocess.run(args,capture_output=True,text=True,timeout=60);attempt.update(returncode=r.returncode,stdout=r.stdout,stderr=r.stderr);marker.write_text(json.dumps(attempt,indent=2)+'\n')
    assert attempt['object_sha256']==sha(m.COMBINED) and attempt['script_sha256']==sha(HERE/'strict-configuration.ld')
    analyze(combine,protected,retire,reviewpins,attempt)
if __name__=='__main__':main()
