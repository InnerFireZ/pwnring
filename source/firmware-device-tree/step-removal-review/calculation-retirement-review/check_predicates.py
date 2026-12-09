#!/usr/bin/env python3
"""Original-vs-predicate M0 proof. No firmware output or canonical source change."""
from pathlib import Path
import importlib.util
import hashlib,io,json,math,subprocess,tempfile
from elftools.elf.elffile import ELFFile
from unicorn import Uc,UC_ARCH_ARM,UC_MODE_THUMB,UC_MODE_MCLASS,UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE
from unicorn.arm_const import *
HERE=Path(__file__).resolve().parent;ROOT=HERE.parents[3];BIAS=0x825fb0
PIN='2d0f480efde36a17bdd1896020fff2a4f2b3105da72077b1d0b9664a29aaf1c2'
PRIVATE=[(0x20dbdc,0x20dbdd),(0x20dbe0,0x20dbe3),(0x20dbe4,0x20dbe8),(0x20dbe9,0x20dbee),(0x20dc20,0x20dc25),(0x20dc2c,0x20dc68),(0x20dc7c,0x20dc84)]
STEP_CODE=[(0x83f0e8,0x83f240),(0x83f240,0x83f3d0),(0x83f3d0,0x83f422),(0x83f068,0x83f0e0),(0x83eb20,0x83ebbc),(0x83f594,0x83f5a0),(0x83f8e8,0x83f900)]
SAVED=[UC_ARM_REG_R4,UC_ARM_REG_R5,UC_ARM_REG_R6,UC_ARM_REG_R7,UC_ARM_REG_R8,UC_ARM_REG_R9,UC_ARM_REG_R10,UC_ARM_REG_R11]
def signed(x):return x if x<0x80000000 else x-0x100000000
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def assemble(tmp):
 obj=tmp/'predicates.o'
 subprocess.run(['clang','--target=arm-none-eabi','-mcpu=cortex-m0plus','-mthumb','-c',str(HERE/'predicates.S'),'-o',str(obj)],check=True)
 script=tmp/'predicates.ld';linked=tmp/'predicates.elf'
 script.write_text('ENTRY(predicate_f240)\nnative_divmod = 0x83d593;\nSECTIONS { .pred_smoothing 0x83f0e8 : { *(.text.predicate_f0e8_smoothing) } .pred_f240 0x83f240 : { *(.text.predicate_f240) } /DISCARD/ : { *(.ARM.exidx*) } }\n')
 linker=ROOT/'analysis/hid-project/tools/lld/usr/lib/llvm-21/bin/ld.lld';assert linker.is_file()
 subprocess.run([str(linker),'-T',str(script),str(obj),'-o',str(linked)],check=True)
 elf=ELFFile(io.BytesIO(linked.read_bytes()));a=elf.get_section_by_name('.pred_f240').data();b=elf.get_section_by_name('.pred_smoothing').data()
 assert len(a)==20 and len(b)==48
 assert not [s.name for s in elf.get_section_by_name('.symtab').iter_symbols() if s.name and s['st_shndx']=='SHN_UNDEF']
 return {0x83f240:a,0x83f0e8:b},sha(obj)
class Machine:
 def __init__(self,raw,replacements=None,profile_mode=3):
  self.cpu=Uc(UC_ARCH_ARM,UC_MODE_THUMB|UC_MODE_MCLASS);c=self.cpu
  c.mem_map(0x820000,0x30000);c.mem_write(BIAS,raw);c.mem_map(0x200000,0x10000);c.mem_map(0x1000,0x40000)
  self.poison=[];self.reads=set();self.writes=set();self.calls={};self.clear_calls=[];self.emissions=0;self.pending_stores=0
  for entry,data in (replacements or {}).items():
   end=0x83f240 if entry==0x83f0e8 else 0x83f3d0;c.mem_write(entry,data);c.mem_write(entry+len(data),b'\xa5'*(end-entry-len(data)));self.poison.append((entry+len(data),end))
  # Supplied user-profile values are fixtures, not field-identity assumptions.
  c.mem_write(0x208598,bytes([30,0,3,170,0,0,profile_mode,0])+bytes(8));self.put(0x2085a4,60)
  c.hook_add(UC_HOOK_CODE,self.code);c.hook_add(UC_HOOK_MEM_READ,self.read);c.hook_add(UC_HOOK_MEM_WRITE,self.write)
 def put(self,a,v,n=4):self.cpu.mem_write(a,int(v).to_bytes(n,'little'))
 def get(self,a,n=4):return int.from_bytes(self.cpu.mem_read(a,n),'little')
 def ret(self,v=0):self.cpu.reg_write(UC_ARM_REG_R0,v&0xffffffff);self.cpu.reg_write(UC_ARM_REG_PC,self.cpu.reg_read(UC_ARM_REG_LR))
 def overlap(self,a,n):return any(a<z and a+n>x for x,z in self.poison)
 def read(self,c,access,a,n,v,_):
  assert not self.overlap(a,n),'Poisoned calculation read '+hex(a)
  if 0x207c00<=a<0x20ec00:self.reads.add((c.reg_read(UC_ARM_REG_PC),a,n))
 def write(self,c,access,a,n,v,_):
  if c.reg_read(UC_ARM_REG_PC) in (0x83f0b0,0x83f0c2):
   assert a==0x20dbdc and n==1
   self.pending_stores+=1
  if 0x207c00<=a<0x20ec00:self.writes.add((c.reg_read(UC_ARM_REG_PC),a,n))
 def code(self,c,a,n,_):
  assert not self.overlap(a,n),'Poisoned calculation execution '+hex(a)
  self.calls[a]=self.calls.get(a,0)+1
  if a==0x1000:c.emu_stop();return
  if a in (0x83d57e,0x83d592):
   assert c.reg_read(UC_ARM_REG_R1),'Zero division boundary'
  if a==0x83f040:self.ret(math.isqrt(c.reg_read(UC_ARM_REG_R0)));return
  if a==0x3f918:
   p,n=c.reg_read(UC_ARM_REG_R0),c.reg_read(UC_ARM_REG_R1);assert p==0x20dbe8 and n==0x15c
   self.clear_calls.append((p,n));c.mem_write(p,bytes(n));self.ret(p);return
  if a==0x83f068:self.emissions+=1
  spans=[(0x83d57e,0x83d700),(0x83df2c,0x83df84),(0x83df84,0x83e1b2),(0x83de78,0x83deda),(0x83dee4,0x83df28),(0x83ebd0,0x83ec0a),(0x83f8bc,0x83f8d4),(0x83f48c,0x83f558),(0x83f5f4,0x83f7f0),(0x83f904,0x83f988),(0x83f42c,0x83f482),(0x83e8fc,0x83e916),(0x83e918,0x83e93e),*STEP_CODE]
  assert any(x<=a<z for x,z in spans),'Unexpected native code '+hex(a)
 def invoke(self,entry,*args):
  c=self.cpu
  for r,v in zip((UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_R2,UC_ARM_REG_R3),args):c.reg_write(r,v&0xffffffff)
  before=[0xa5000000+i for i in range(8)]
  for r,v in zip(SAVED,before):c.reg_write(r,v)
  c.reg_write(UC_ARM_REG_SP,0x203000);c.reg_write(UC_ARM_REG_LR,0x1001)
  c.mem_write(0x202e80,b'\x5a'*32);c.mem_write(0x203000,b'\xa6'*32)
  c.emu_start(entry|1,0,count=20000)
  assert c.reg_read(UC_ARM_REG_PC)==0x1000,'Instruction bound'
  assert c.reg_read(UC_ARM_REG_SP)==0x203000 and [c.reg_read(r) for r in SAVED]==before
  assert bytes(c.mem_read(0x202e80,32))==b'\x5a'*32 and bytes(c.mem_read(0x203000,32))==b'\xa6'*32
  return c.reg_read(UC_ARM_REG_R0)
 def retained(self):
  data=bytearray(self.cpu.mem_read(0x207c00,0x20ec00-0x207c00))
  for a,z in PRIVATE:data[a-0x207c00:z-0x207c00]=bytes(z-a)
  return data
def main():
 raw=(ROOT/'firmware/original/R11C_1304/RT11C_1.00.17_251215.bin').read_bytes();assert hashlib.sha256(raw).hexdigest()==PIN
 math_dir=HERE/'independent-derived-reader/math-boundaries'
 spec=importlib.util.spec_from_file_location('step_math_qualification',math_dir/'check_math.py')
 module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
 assert sum(x['instruction_count'] for x in module.inspect(raw))==369
 calibration_path=HERE.parent/'rea-step-slice/calibration-math-checks.json'
 calibration=json.loads(calibration_path.read_text())
 assert calibration['original_sha256']==PIN and calibration['no_global_access_or_calls']
 assert calibration['adapter_sha256']==sha(calibration_path.parent/'check_calibration_math.py')
 assert calibration['reused_checker_sha256']==sha(math_dir/'check_math.py')
 assert sum(x['instruction_count'] for x in calibration['routines'])==70
 with tempfile.TemporaryDirectory(prefix='r11c-calc-predicate-',dir='/tmp') as t:
  replacements,obj_hash=assemble(Path(t));comparisons=0
  for entry in (0x83f240,0x83f0e8):
   for a in (0,879,880,881,2200,4000,6000,12000,0xffffffff,0x80000000):
    for b in (0,4,5,6,20,80,0xffffffff):
     for prior in (0,1,0x7fffffff,0xffffffff):
      old,new=Machine(raw),Machine(raw,replacements)
      old.put(0x20dc28,prior);new.put(0x20dc28,prior)
      got=old.invoke(entry,a,b);replacement=new.invoke(entry,a,b)
      expected=int(signed(b)>=5 and (entry==0x83f0e8 or signed(a)>=880))
      assert got==replacement==expected,(hex(entry),a,b,prior,got,replacement,expected)
      assert old.get(0x20dc28)==new.get(0x20dc28),'EWMA changed'
      for pc,p,n in old.writes|new.writes:
       assert any(x<=p and p+n<=z for x,z in [*PRIVATE,(0x20dc28,0x20dc2c)]),('Calculation side effect',hex(pc),hex(p),n)
      comparisons+=1
  frames=0;scenarios=[];all_reads=set();old_emissions=0;old_clears=0;new_clears=0;old_pending_stores=0;independent_updates=0
  vectors=[]
  for k in range(1200):
   z=8192+int(5000*math.sin(2*math.pi*k/20));x=int(500*math.sin(2*math.pi*k/31));vectors.append((x,0,z))
  vectors+= [(0,0,8192)]*200
  # Modes5/6 also exercise the independent contribution, whose full return is
  # dead at the preserved caller and whose math CFG has no global accesses.
  # Original helper83e918 executes for its modes; its separate13-case receipt
  # qualifies the DC28 read, while this fixture still models arithmetic boundaries.
  for mode in range(7):
   old,new=Machine(raw,profile_mode=mode),Machine(raw,replacements,profile_mode=mode)
   updates=0
   for index,vector in enumerate(vectors):
    old.invoke(0x83f48c,*vector);new.invoke(0x83f48c,*vector)
    if mode>4 and index%20==0:
     old_before,new_before=old.get(0x20dbe4,2),new.get(0x20dbe4,2)
     old.invoke(0x83f8bc,100+index%80);new.invoke(0x83f8bc,100+index%80)
     assert (old.get(0x20dbe4,2)-old_before)&0xffff==(new.get(0x20dbe4,2)-new_before)&0xffff,'Independent contribution changed'
     updates+=1;independent_updates+=1
    assert old.retained()==new.retained(),('Retained driver state differs',mode,frames)
    frames+=1
   assert old.emissions>0 and new.emissions==0,(mode,old.emissions,new.emissions)
   assert old.clear_calls==new.clear_calls
   all_reads|=old.reads|new.reads;old_emissions+=old.emissions
   assert old.pending_stores>0 and new.pending_stores==0
   old_pending_stores+=old.pending_stores
   old_clears+=len(old.clear_calls);new_clears+=len(new.clear_calls)
   scenarios.append(dict(profile_mode=mode,frames=len(vectors),original_emitter_calls=old.emissions,replacement_emitter_calls=new.emissions,original_pending_stores=old.pending_stores,replacement_pending_stores=new.pending_stores,clear_calls=len(old.clear_calls),equal_native_independent_additions=updates,retained_state_equal=True))
  escapes=[]
  for pc,a,n in all_reads:
   if any(a<z and a+n>x for x,z in PRIVATE) and not any(x<=pc<z for x,z in STEP_CODE):
    if (pc,a,n)!=(0x83f8cc,0x20dbe4,2):escapes.append((hex(pc),hex(a),n))
  assert not escapes,escapes
  result=dict(stock_sha256=PIN,checker_sha256=sha(Path(__file__)),predicate_source_sha256=sha(HERE/'predicates.S'),temporary_object_sha256=obj_hash,replacement_bytes={hex(k):v.hex() for k,v in replacements.items()},predicate_comparisons=comparisons,driver_frames=frames,scenarios=scenarios,native_independent_additions=independent_updates,math_cfg_receipt_sha256=sha(math_dir/'math-checks.json'),calibration_math_receipt_sha256=sha(calibration_path),original_emission_calls=old_emissions,replacement_emission_calls=0,original_pending_stores=old_pending_stores,replacement_pending_stores=0,retained_private_reads=[],preserved_mixed_accumulator_read=dict(pc='0x83f8cc',address='0x20dbe4',bytes=2,reason='Independent accumulation and typed output drains remain; only step-derived contribution is omitted'),old_clear_calls=old_clears,new_clear_calls=new_clears,retained_state_equal=True,qualified_reclaim_bytes=0,qualification_pending='Independent root fixed-range review; remaining sqrt/clear model limits explicit; no approval from local fixtures',substitutions=['all RAM and profile/input vectors synthetic','integer magnitude square root modeled; native division,multiply,and all calibration/independent numeric helpers execute','ROM clear boundary models only existing348-byte zero semantics; no ROM bytes executed'],canonical_changes=False,firmware_image_created=False,hardware_tested=False,flash_ready=False)
  (HERE/'predicate-checks.json').write_text(json.dumps(result,indent=2)+'\n')
  print(json.dumps({k:result[k] for k in ('predicate_comparisons','driver_frames','original_emission_calls','replacement_emission_calls','retained_state_equal')}))
if __name__=='__main__':main()
