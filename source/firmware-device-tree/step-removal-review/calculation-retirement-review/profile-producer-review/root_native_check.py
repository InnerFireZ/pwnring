#!/usr/bin/env python3
"""Focused original/new profile and independent-calorie execution; no image."""
from pathlib import Path
import hashlib, json, sys, tempfile
HERE=Path(__file__).resolve().parent; PARENT=HERE.parent
sys.path.insert(0,str(PARENT))
import check_predicates as proof
from check_adversarial import Audit

def state(machine):
    data=bytearray(machine.cpu.mem_read(0x207c00,0x7000))
    data[0x20dbe1-0x207c00:0x20dbe3-0x207c00]=bytes(2)
    return data

def retire(machine,review):
    for patch in review['mandatory_entry_patches']:
        machine.cpu.mem_write(int(patch['address'],16),bytes.fromhex(patch['replacement']))
    for span in review['ranges']:
        a,z=int(span['start'],16),int(span['end_exclusive'],16)
        machine.cpu.mem_write(a,b'\xa5'*(z-a));machine.poison.append((a,z))

def main():
    raw=(proof.ROOT/'firmware/original/R11C_1304/RT11C_1.00.17_251215.bin').read_bytes()
    assert hashlib.sha256(raw).hexdigest()==proof.PIN
    assert raw[0x83f832-proof.BIAS:0x83f836-proof.BIAS].hex()=='fff775f9'
    assert proof.sha(PARENT/'reclaim-contract.json')=='f4e3be9b1ac66cbdb0bdd2a1e597245cf6d17b50dda7325d7c97f1257ede5a3e'
    emitter=json.loads((PARENT/'emitter-leaf-review/root-range-review.json').read_text())
    assert emitter['root_reviewed_aligned_bytes']==140
    frozen={str(p):proof.sha(p) for p in [PARENT/'reclaim-contract.json',PARENT/'predicate-checks.json',HERE/'proposal-checks.json',HERE/'reviewed-source.json']}
    cases=[]
    with tempfile.TemporaryDirectory(prefix='root-profile-step-',dir='/tmp') as directory:
        prefixes,_=proof.assemble(Path(directory))
        for mode in (0,1,2,3,4,5,6,255,0x105):
            for age in (39,40,65,100,101,0xffffffff):
                for smooth in (0,5000):
                    old,new=Audit(raw,prefixes),Audit(raw,prefixes)
                    for machine in (old,new):
                        retire(machine,emitter)
                        machine.put(0x20dc28,smooth)
                        machine.put(0x20dbe1,0xa537,2)
                        machine.put(0x20dbe4,0xfff0,2)
                    new.cpu.mem_write(0x83f832,bytes.fromhex('c046c046'))
                    for a,z in ((0x83eb20,0x83ebd0),(0x83e918,0x83e94c)):
                        new.cpu.mem_write(a,bytes.fromhex('7047'))
                        new.cpu.mem_write(a+4,b'\xa5'*(z-a-4));new.poison.append((a+4,z))
                    old.invoke(0x83f820,mode,age);new.invoke(0x83f820,mode,age)
                    expected_age=age if ((age-40)&0xffffffff)<61 else 65
                    assert old.get(0x20859e,1)==new.get(0x20859e,1)==mode&255
                    assert old.get(0x208599,1)==new.get(0x208599,1)==expected_age
                    assert state(old)==state(new) and old.get(0x20dc28)==new.get(0x20dc28)==smooth
                    assert not new.calls.get(0x83eb20,0) and not new.calls.get(0x83e918,0)
                    old_result=old.invoke(0x83f8bc,220);new_result=new.invoke(0x83f8bc,220)
                    assert old_result==new_result and state(old)==state(new)
                    assert not new.calls.get(0x83eb20,0) and not new.calls.get(0x83e918,0)
                    cases.append(dict(mode=mode,age=age,smoothing=smooth,profile_and_retained_state_equal=True,independent_return=old_result))
    assert len(cases)==108 and all(proof.sha(Path(p))==pin for p,pin in frozen.items())
    report=dict(checker_sha256=proof.sha(Path(__file__)),original_sha256=proof.PIN,cases=cases,native_profile_pairs=108,native_independent_pairs=108,masked_global_bytes_only=['20dbe1','20dbe2'],prior_guards_and_emitter_retirement_applied=True,proposed_helper_interiors_poisoned=True,dc28_unchanged=True,source_receipts_unchanged=frozen,caller_scratch_return_closure='Static proposal/publisher evidence; profile R0/scratch results are not claimed equal',synthetic_ram_only=True,no_hardware_or_packing=True,flash_ready=False)
    (HERE/'root-native-checks.json').write_text(json.dumps(report,indent=2)+'\n')
    print('PASS:108 profile pairs+108 independent pairs;only step coefficient bytes excluded;no retired helper entry/interior use')

if __name__=='__main__':main()
