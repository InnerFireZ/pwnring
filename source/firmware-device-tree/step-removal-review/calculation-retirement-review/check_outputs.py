#!/usr/bin/env python3
"""Original caller/drain/output proof; independent math is qualified separately."""
from pathlib import Path
import hashlib,json,struct
from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
from unicorn import Uc,UC_ARCH_ARM,UC_MODE_THUMB,UC_MODE_MCLASS,UC_HOOK_CODE,UC_HOOK_MEM_WRITE
from unicorn.arm_const import *
import check_predicates as prior
HERE=Path(__file__).resolve().parent;ROOT=HERE.parents[3];BIAS=0x825fb0
SAVED=[UC_ARM_REG_R4,UC_ARM_REG_R5,UC_ARM_REG_R6,UC_ARM_REG_R7,UC_ARM_REG_R8,UC_ARM_REG_R9,UC_ARM_REG_R10,UC_ARM_REG_R11]

def main():
 raw=(ROOT/'firmware/original/R11C_1304/RT11C_1.00.17_251215.bin').read_bytes()
 assert hashlib.sha256(raw).hexdigest()==prior.PIN
 read=lambda a,n:raw[a-BIAS:a-BIAS+n]
 word=lambda a:struct.unpack('<I',read(a,4))[0]
 assert word(0x83f580)==word(0x83f590)==0x20dbdc
 pins={0x83f574:'0249002248894a817047',0x83f584:'0249002208890a817047',0x831aaa:'4f490c31ca691018c86170474c490c314a69101848617047',0x831c3e:'374840697047',0x831c44:'10b535486421c0690bf097fcc9e5',0x830bd0:'0e20205ea189401a2189',0x82afa0:'06f04dfe064606f04dfe0546',0x82afc4:'300c6946c871300a08724e72280c8872280ac8720d73'}
 for a,h in pins.items():assert read(a,len(bytes.fromhex(h))).hex()==h,hex(a)
 assert word(0x831be8)==0x20bb04 and word(0x831d1c)==0x20bb10
 md=Cs(CS_ARCH_ARM,CS_MODE_THUMB);calls=[];pointers=[]
 for off in range(len(raw)-3):
  if struct.unpack_from('<I',raw,off)[0] in (0x83f8bc,0x83f8bd):pointers.append(hex(BIAS+off))
  if off<0x450 or off&1:continue
  i=next(md.disasm(raw[off:off+4],BIAS+off),None)
  if i and i.mnemonic=='bl' and i.op_str=='#0x83f8bc':calls.append(i.address)
 assert calls==[0x830bcc] and not pointers
 # The independent producer is called only from the same cadence that first
 # drains both mixed outputs. This ordering does not depend on a pending step.
 producer_calls=[]
 for off in range(0x450,len(raw)-3,2):
  i=next(md.disasm(raw[off:off+4],BIAS+off),None)
  if i and i.mnemonic=='bl' and i.op_str=='#0x830b60':producer_calls.append(i.address)
 assert producer_calls==[0x830d12]
 edges={};todo=[0x830c20]
 while todo:
  pc=todo.pop()
  if pc in edges:continue
  assert 0x830c20<=pc<0x830d30 or 0x830d4c<=pc<0x830dba,hex(pc)
  i=next(md.disasm(read(pc,4),pc));targets=[]
  if i.mnemonic=='pop' and 'pc' in i.op_str:pass
  elif i.mnemonic.startswith('b') and i.mnemonic not in ('bl','bics'):
   assert i.op_str.startswith('#');targets.append(int(i.op_str[1:],16))
   if i.mnemonic!='b':targets.append(pc+i.size)
  else:targets.append(pc+i.size)
  edges[pc]=targets;todo.extend(targets)
 for required in (0x830c3e,0x830c44):
  visited=set();todo=[0x830c20]
  while todo:
   pc=todo.pop()
   if pc in visited or pc==required:continue
   visited.add(pc);todo.extend(edges[pc])
  assert 0x830d12 not in visited,('Independent update bypasses drain',hex(required))
 named=json.loads((HERE.parent/'phone-evidence.json').read_text())
 today=next(r['normalized_result']['source']['text'] for r in named['records'] if r.get('normalized_result',{}).get('class_name','').endswith('.TodaySportDataRsp'))
 for text in ('setCalorie(BLEDataFormatUtils.bytes2Int(new byte[]{bArr[6], bArr[7], bArr[8]}))','setWalkDistance(BLEDataFormatUtils.bytes2Int(new byte[]{bArr[9], bArr[10], bArr[11]}))'):assert text in today
 math_path=HERE/'independent-derived-reader/math-boundaries/math-checks.json'
 math=json.loads(math_path.read_text())
 assert math['source_sha256']==prior.PIN and math['total_instructions']==369
 assert math['source_owned_global_accesses']==[] and math['argument_register_dependencies_proved']
 assert prior.sha(math_path.parent/'check_math.py')==math['checker_sha256']
 initializer_path=HERE.parent/'rea-step-slice/initializer-checks.json'
 initializer=json.loads(initializer_path.read_text())
 assert initializer['original_sha256']==prior.PIN and len(initializer['cases'])==3
 assert prior.sha(initializer_path.parent/'check_workspace_initializer.py')==initializer['checker_sha256']

 class Machine:
  def __init__(self):
   self.c=Uc(UC_ARCH_ARM,UC_MODE_THUMB|UC_MODE_MCLASS);c=self.c
   c.mem_map(0x820000,0x30000);c.mem_write(BIAS,raw);c.mem_map(0x200000,0x10000);c.mem_map(0x1000,0x1000)
   self.boundary_calls=[];self.writes=[];self.returned=None;self.helper_result=0;self.stop=0x1000
   c.hook_add(UC_HOOK_CODE,self.code);c.hook_add(UC_HOOK_MEM_WRITE,self.write)
  def put(self,a,v,n=4):self.c.mem_write(a,(v&((1<<(8*n))-1)).to_bytes(n,'little'))
  def get(self,a,n=4):return int.from_bytes(self.c.mem_read(a,n),'little')
  def write(self,c,access,a,n,v,_):self.writes.append((a,n,v))
  def code(self,c,a,n,_):
   if a==self.stop:c.emu_stop();return
   if a==0x83ebd0:
    self.boundary_calls.append(c.reg_read(UC_ARM_REG_R0))
    c.reg_write(UC_ARM_REG_R0,self.helper_result);c.reg_write(UC_ARM_REG_PC,c.reg_read(UC_ARM_REG_LR));return
   if a==0x830bd0:self.returned=c.reg_read(UC_ARM_REG_R0)
   assert any(x<=a<z for x,z in ((0x83f574,0x83f57e),(0x83f584,0x83f58e),(0x83f8bc,0x83f8d4),(0x830bcc,0x830bda),(0x830c3e,0x830c54),(0x831aaa,0x831ac2),(0x831c3e,0x831c52),(0x8317e6,0x8317e8),(0x83d57e,0x83d700))),hex(a)
  def invoke(self,entry,arg=0,stop=0x1000):
   c=self.c;self.stop=stop
   for k,r in enumerate(SAVED):c.reg_write(r,0xa5000000+k)
   c.reg_write(UC_ARM_REG_R0,arg);c.reg_write(UC_ARM_REG_SP,0x203000);c.reg_write(UC_ARM_REG_LR,0x1001)
   c.mem_write(0x202e80,b'\x5a'*32);c.mem_write(0x203020,b'\xa6'*32)
   if entry==0x830bcc:
    c.reg_write(UC_ARM_REG_R4,0x202100)
    self.put(0x20210e,100,2);self.put(0x20210c,30,2);self.put(0x202108,7,2)
   c.emu_start(entry|1,0,count=2000)
   assert c.reg_read(UC_ARM_REG_PC)==stop and c.reg_read(UC_ARM_REG_SP)==0x203000
   assert bytes(c.mem_read(0x202e80,32))==b'\x5a'*32 and bytes(c.mem_read(0x203020,32))==b'\xa6'*32
   if entry not in (0x830bcc,0x830c3e):assert [c.reg_read(r) for r in SAVED]==[0xa5000000+k for k in range(8)]
   return c.reg_read(UC_ARM_REG_R0)

 drain=[]
 for calories,distance in ((0,0),(1,99),(0xffff,0xffff),(1234,5678)):
  m=Machine();m.put(0x20dbe4,calories,2);m.put(0x20dbe6,distance,2)
  m.put(0x20bb24,0xfffffff0);m.put(0x20bb2c,0x1000)
  m.invoke(0x830c3e,stop=0x830c54)
  assert m.get(0x20dbe4,2)==m.get(0x20dbe6,2)==0
  assert m.get(0x20bb24)==(0xfffffff0+calories)&0xffffffff
  assert m.get(0x20bb2c)==0x1000+distance and m.c.reg_read(UC_ARM_REG_R7)==distance
  assert m.invoke(0x831c3e)==(0xfffffff0+calories)&0xffffffff
  assert m.invoke(0x831c44)==(0x1000+distance)//100
  drain.append(dict(calorie_delta=calories,distance_delta=distance,actual_drain_and_totals=True,saved_registers_sp_guards=True))
 caller=[]
 for mode in (0,4,5,6):
  for result in (0,5,0x12345678,0xffffffff):
   m=Machine();m.helper_result=result;m.put(0x20859e,mode,1);m.put(0x20dbe4,0xfff0,2)
   got=m.invoke(0x830bcc,123,stop=0x830bda)
   expected=(result+0xfff0)&0xffffffff if mode>4 else 123
   assert m.returned==expected and got==70 and m.c.reg_read(UC_ARM_REG_R1)==7
   assert m.get(0x20dbe4,2)==((result+0xfff0)&0xffff if mode>4 else 0xfff0)
   assert m.boundary_calls==([123] if mode>4 else [])
   assert all(0x202ea0<=a and a+n<=0x203000 or a==0x20dbe4 and n==2 for a,n,_ in m.writes)
   caller.append(dict(profile_mode=mode,opaque_helper_return=hex(result),actual_full_return=hex(m.returned),caller_r0_before_next_call=got,caller_r1_before_next_call=7,full_return_dead=True))
 result=dict(original_sha256=prior.PIN,checker_sha256=prior.sha(Path(__file__)),source_pins={hex(a):h for a,h in pins.items()},independent_reader_receipt_sha256=prior.sha(HERE/'independent-derived-reader/reader-checks.json'),initializer_receipt_sha256=prior.sha(HERE.parent/'rea-step-slice/initializer-checks.json'),named_phone_evidence_sha256=prior.sha(HERE.parent/'phone-evidence.json'),actual_drain_cases=drain,actual_caller_cases=caller,f8bc_observed_direct_callers=[hex(a) for a in calls],f8bc_pointer_words=pointers,f8bc_preserved=True,f8bc_full_return_dead_at_only_observed_caller=True,independent_producer_callers=[hex(a) for a in producer_calls],cadence_cfg_instructions=len(edges),both_drains_dominate_independent_production=True,calorie_total='20dbe4 ->83f584 ->831ab6 ->20bb24 ->831c3e -> frame7..9',distance_total='20dbe6 ->83f574 ->831aaa ->20bb2c ->831c44 unsigned divide100 -> frame10..12',independent_contributions_preserved='Retain83f8bc,83ebd0 and all math helpers, independent caller830b60 and cadence830c20; do not clear or fix totals/coefficient bytes.',substitutions=['All RAM/inputs synthetic','83ebd0 returns selected values only in caller-liveness cases; independent math qualification remains separate','Actual current native unsigned divider executes in total getter cases','Cadence CFG models ordinary BL return only; no callee/fault behavior is changed or qualified'],math_cfg_receipt_sha256=prior.sha(math_path),hidden_coefficient_read_gap_closed=True,requires_independent_root_contract_review=True,qualified_reclaim_bytes=0,canonical_changes=False,flash_ready=False)
 (HERE/'output-checks.json').write_text(json.dumps(result,indent=2)+'\n')
 print('PASS:4 actual paired drains/typed totals +16 full-return caller cases; named calorie/distance mapping; separately pinned math CFG closes hidden reads')

if __name__=='__main__':main()
