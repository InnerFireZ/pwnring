#!/usr/bin/env python3
"""Three-helper observed references only; no execution or image modification."""
from pathlib import Path
import hashlib,json,struct
from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
HERE=Path(__file__).resolve().parent;ROOT=HERE.parents[4];BASE=ROOT/'analysis/r11c-1304-stock';BIAS=0x825fb0
PIN='2d0f480efde36a17bdd1896020fff2a4f2b3105da72077b1d0b9664a29aaf1c2'
SPANS=((0x83eb20,0x83ebd0),(0x83e918,0x83e94c),(0x83f594,0x83f5a4))
sha=lambda p:hashlib.sha256(p.read_bytes()).hexdigest()
def inside(address,ranges):return any(a<=address<z for a,z in ranges)
def scan(data,start,include_words=True):
    decoder=Cs(CS_ARCH_ARM,CS_MODE_THUMB);refs={hex(a):{k:[] for k in ('branches','words','adr','literal_loads')} for a,z in SPANS};pools={}
    for off in range(len(data)):
        address=start+off
        if off+4>len(data):continue
        if include_words:
            word=struct.unpack_from('<I',data,off)[0]
            for a,z in SPANS:
                if a<=word&~1<z:refs[hex(a)]['words'].append([address,word])
        if address<BIAS+0x450 or address&1:continue
        half=struct.unpack_from('<H',data,off)[0]
        if half&0xf800 in (0xa000,0x4800):
            target=((address+4)&~3)+4*(half&255)
            if half&0xf800==0x4800:pools.setdefault(target,[]).append(address)
            for a,z in SPANS:
                if a<=target<z:refs[hex(a)]['adr' if half&0xf800==0xa000 else 'literal_loads'].append([address,target])
        ins=next(decoder.disasm(data[off:off+4],address,count=1),None)
        if ins and ins.mnemonic.startswith('b') and ins.mnemonic not in ('bx','blx','bics','bkpt') and ins.op_str.startswith('#'):
            target=int(ins.op_str[1:],16)
            for a,z in SPANS:
                if a<=target<z:refs[hex(a)]['branches'].append([address,ins.mnemonic,target])
    return refs,pools
def main():
    original=ROOT/'firmware/original/R11C_1304/RT11C_1.00.17_251215.bin';assert sha(original)==PIN;raw=original.read_bytes()
    contract_path=HERE.parent/'reclaim-contract.json';assert sha(contract_path)=='f4e3be9b1ac66cbdb0bdd2a1e597245cf6d17b50dda7325d7c97f1257ede5a3e'
    contract=json.loads(contract_path.read_text());emitter_path=HERE.parent/'emitter-leaf-review/root-range-review.json';emitter=json.loads(emitter_path.read_text())
    assert emitter['prior_contract_sha256']==sha(contract_path) and emitter['root_reviewed_aligned_bytes']==140
    assert sha(HERE.parent/'emitter-leaf-review/unreachable-checks.json')==emitter['worker_receipt_sha256']
    retired=[(int(r['start'],16),int(r['end_exclusive'],16)) for r in contract['potential_overwrite_ranges']+emitter['ranges']]
    for r in contract['potential_overwrite_ranges']+emitter['ranges']:
        a=int(r['start'],16);z=int(r['end_exclusive'],16);assert hashlib.sha256(raw[a-BIAS:z-BIAS]).hexdigest()==r['sha256']
    for guard in contract['source_guards']+contract['required_retained_prefixes']+emitter['retained_neighbor_guards']+emitter['mandatory_entry_patches']:
        a=int(guard['address'],16);expected=bytes.fromhex(guard['expected']);assert raw[a-BIAS:a-BIAS+len(expected)]==expected
    # Inspect approved replacement bytes separately at their original addresses.
    # No patched image/overlay is emitted or used as a new executable.
    replacement_refs=[]
    for prefix in contract['required_retained_prefixes']+emitter['mandatory_entry_patches']:
        a=int(prefix['address'],16);replacement=bytes.fromhex(prefix['replacement']);refs,unused=scan(replacement,a)
        assert not any(rows for helper in refs.values() for rows in helper.values())
        replacement_refs.append(dict(address=hex(a),replacement_bytes=len(replacement),helper_references=[]))
    refs,pools=scan(raw,BIAS)
    assert all(not helper['words'] and not helper['adr'] for helper in refs.values())
    for a,z in SPANS:
        assert all(a<=site<z for site,target in refs[hex(a)]['literal_loads'])
    false=[dict(address='0x83eb1c',word='0x20dd44',pc_loads=[hex(a) for a in pools[0x83eb1c]],apparent_branch_target='0x83eba8'),
           dict(address='0x83ebc4',word='0x20dbdc',pc_loads=[hex(a) for a in pools[0x83ebc4]],apparent_branch_target='0x83eb80')]
    assert struct.unpack_from('<I',raw,0x83eb1c-BIAS)[0]==0x20dd44 and pools[0x83eb1c]==[0x83ea88]
    assert struct.unpack_from('<I',raw,0x83ebc4-BIAS)[0]==0x20dbdc and pools[0x83ebc4]==[0x83eb28]
    expected_calls={0x83eb20:[0x83f0a4,0x83f0d2,0x83f832],0x83e918:[0x83eb80,0x83eba2],0x83f594:[0x8330c6,0x83e91a,0x83eb38]}
    for target,sites in expected_calls.items():assert [a for a,m,t in refs[hex(target)]['branches'] if m=='bl' and t==target]==sites
    witnesses=[dict(helper='0x83eb20',retained_callsite='0x83f832',reason='Retained driver call outside676andconditional140',qualified_bytes=0),
        dict(helper='0x83e918',retained_callsite='0x83eb80/0x83eba2',reason='Calls inside retained83eb20 helper',qualified_bytes=0),
        dict(helper='0x83f594',retained_callsite='0x8330c6',reason='Independent external call outside all accepted retirement ranges',qualified_bytes=0)]
    assert not inside(0x83f832,retired) and not inside(0x8330c6,retired)
    assert inside(0x83f0a4,retired) and inside(0x83f0d2,retired)
    assert not any(inside(a,retired) for a in [0x83eb80,0x83eba2,0x83e91a,0x83eb38])
    # Keep the full48B EWMA prefix and its retained state contract untouched.
    prefix=next(p for p in contract['required_retained_prefixes'] if p['address']=='0x83f0e8');assert prefix['bytes']==48
    pins=json.loads((BASE/'runtime-port/release-status.json').read_text())['sources_sha256'];assert len(pins)==195 and all(sha(ROOT/n)==v for n,v in pins.items())
    report=dict(original_sha256=PIN,three_helper_spans=[dict(entry=hex(a),end_exclusive=hex(z),sha256=hashlib.sha256(raw[a-BIAS:z-BIAS]).hexdigest()) for a,z in SPANS],
        observed_original_references=refs,literal_word_false_branches=false,approved_replacement_refs=replacement_refs,
        incoming_entry_call_sites={hex(k):[hex(x) for x in v] for k,v in expected_calls.items()},retained_witnesses=witnesses,
        prior676_contract_sha256=sha(contract_path),conditional140_review_sha256=sha(emitter_path),qualified_reclaim_bytes=0,
        ewma48byte_prefix_preserved=True,retirement_contracts_changed=False,sample_nonexecution_used=False,
        whole_program_computed_ingress_proved=False,source_image_modified=False,packing_or_native_execution=False,
        old9800suite_rerun=False,canonical195_inputs_unchanged=True,checker_sha256=sha(Path(__file__)),flash_ready=False)
    (HERE/'checks.json').write_text(json.dumps(report,indent=2)+'\n');print('PASS:83eb20/83e918/83f594 each has retained incoming path;0B;full48Bprefix preserved;no execution/patch')
if __name__=='__main__':main()
