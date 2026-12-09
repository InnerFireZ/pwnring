#!/usr/bin/env python3
"""Exactly three bounded checks; no frozen artifact is changed."""
from pathlib import Path
import hashlib,json,struct,tempfile
from unicorn.arm_const import *
import check_predicates as proof
HERE=Path(__file__).resolve().parent;ROOT=HERE.parents[3]
PIN='f4e3be9b1ac66cbdb0bdd2a1e597245cf6d17b50dda7325d7c97f1257ede5a3e'
class Audit(proof.Machine):
 def code(self,c,a,n,u):
  extra=((0x83f5c8,0x83f5ec),(0x83f820,0x83f838),(0x83f83c,0x83f8b6),(0x83f98c,0x83f9a2),(0x83fa04,0x83fa0a),(0x83f574,0x83f57e),(0x83f584,0x83f58e))
  if any(x<=a<z for x,z in extra):
   assert not self.overlap(a,n);self.calls[a]=self.calls.get(a,0)+1;return
  super().code(c,a,n,u)
def main():
 assert proof.sha(HERE/'reclaim-contract.json')==PIN
 raw=(ROOT/'firmware/original/R11C_1304/RT11C_1.00.17_251215.bin').read_bytes()
 assert hashlib.sha256(raw).hexdigest()==proof.PIN
 frozen={n:proof.sha(HERE/n) for n in ('reclaim-contract.json','source-checkpoint.json','predicate-checks.json','closure-checks.json','output-checks.json')}
 # 1. Retained live init/profile paths may not read arbitrarily different
 # excluded fields, and may not clear the mixed output accumulators.
 live=[]
 with tempfile.TemporaryDirectory(prefix='r11c-adversarial-',dir='/tmp') as tmp:
  replacement,_=proof.assemble(Path(tmp))
  for mode in (3,5):
   for order in ((0x83f5c8,0x83f820),(0x83f820,0x83f5c8)):
    old,new=Audit(raw),Audit(raw,replacement)
    for m,pattern in ((old,0x37),(new,0xa5)):
     for a,z in proof.PRIVATE:m.cpu.mem_write(a,bytes([pattern])*(z-a))
     m.put(0x20dc28,5000)
    for entry in order:
     before=(old.get(0x20dbe4),new.get(0x20dbe4))
     assert old.invoke(entry,mode,65)==new.invoke(entry,mode,65)
     assert before==(old.get(0x20dbe4),new.get(0x20dbe4))
     assert old.retained()==new.retained()
    assert not [(pc,a,n) for pc,a,n in old.reads|new.reads if any(a<z and a+n>x for x,z in proof.PRIVATE)]
    live.append(dict(mode=mode,order=[hex(a) for a in order],retained_and_returns_equal=True,mixed_outputs_preserved=True))
 # 2. Root's exact disjoint CFG bounds, plus inherited volatile/flags poison.
 cal=json.loads((HERE.parent/'rea-step-slice/calibration-math-checks.json').read_text())
 contract=json.loads((HERE/'reclaim-contract.json').read_text())
 assert proof.sha(HERE.parent/'rea-step-slice/calibration-math-checks.json')==contract['proof_receipts']['../rea-step-slice/calibration-math-checks.json']
 assert cal['original_sha256']==proof.PIN and cal['no_global_access_or_calls']
 assert proof.sha(HERE.parent/'rea-step-slice/check_calibration_math.py')==cal['adapter_sha256']
 expected={int(e,16):{a for x,z in spans for a in range(int(x,16),int(z,16),2)} for e,spans in cal['exact_code_regions'].items()}
 numeric=[]
 vectors={0x83df7e:[(x,) for x in (0,1,0x80000000,0xffffffff)],0x83dee4:[struct.unpack('<II',struct.pack('<d',x)) for x in (0.,1.5,-1.5,1e9)]}
 for entry,items in vectors.items():
  for args in items:
   baseline=None
   for poison in (0,0x12345678,0x80000000,0xffffffff):
    m=Audit(raw)
    for r in (UC_ARM_REG_R1,UC_ARM_REG_R2,UC_ARM_REG_R3,UC_ARM_REG_R12):m.cpu.reg_write(r,poison)
    m.cpu.reg_write(UC_ARM_REG_APSR,poison&0xf0000000)
    got=m.invoke(entry,*args)
    result=(got,m.cpu.reg_read(UC_ARM_REG_R1)) if entry==0x83df7e else (got,)
    if baseline is None:baseline=result
    assert result==baseline,(hex(entry),args,poison,result,baseline)
    assert set(m.calls)-{0x1000}<=expected[entry] and not m.reads and not m.writes
    numeric.append(dict(entry=hex(entry),arguments=[hex(v) for v in args],poison=hex(poison),result=[hex(v) for v in result]))
 # 3. Native independent additions/drains preserve modulo16 arithmetic.
 # Absolute attribution of a mixed-counter wrap is deliberately not asserted.
 mixed=[]
 for initial in (0,0xfff0,0xffff):
  old,new=Audit(raw),Audit(raw)
  for m in (old,new):
   m.put(0x20859e,5,1);m.put(0x20dbe4,initial,2);m.put(0x20dbe1,255,1);m.put(0x20dbe2,253,1)
  old.invoke(0x83f8e8,1)
  a,b=old.get(0x20dbe4,2),new.get(0x20dbe4,2)
  old.invoke(0x83f8bc,220);new.invoke(0x83f8bc,220)
  delta=(old.get(0x20dbe4,2)-a)&0xffff
  assert delta==(new.get(0x20dbe4,2)-b)&0xffff
  x,y=old.invoke(0x83f584),new.invoke(0x83f584)
  assert (x-y)&0xffff==255 and old.get(0x20dbe4,2)==new.get(0x20dbe4,2)==0
  mixed.append(dict(initial=initial,step_weight=255,independent_delta=delta,old_drain=x,new_drain=y))
 cadence=json.loads((HERE/'output-checks.json').read_text())
 assert cadence['both_drains_dominate_independent_production'] and cadence['cadence_cfg_instructions']==168
 assert all(proof.sha(HERE/n)==pin for n,pin in frozen.items())
 result=dict(checker_sha256=proof.sha(Path(__file__)),contract_sha256=PIN,check1_live_reinit_profile=live,check2_numeric_inherited_state=numeric,check3_native_mixed_order=mixed,new_retained_reader_found=False,frozen_artifacts_unchanged=True,limits=['Cold-only refers to code installed before execution, not disabling retained live reinitialization.','Independent contributions are preserved modulo16; identical reporting time or integer attribution across mixed overflow is not claimed.','Synthetic RAM and declared exact348-byte clear model; no ROM/device action or hardware proof.'],canonical_changes=False,flash_ready=False)
 (HERE/'adversarial-checks.json').write_text(json.dumps(result,indent=2)+'\n')
 print('PASS:3 bounded checks;4 live-init/profile pairs,32 numeric-state cases,3 mixed-wrap cases;frozen artifacts unchanged')
if __name__=='__main__':main()
