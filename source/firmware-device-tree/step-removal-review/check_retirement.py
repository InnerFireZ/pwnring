#!/usr/bin/env python3
"""Offline-only small step producer retirement ABI/poison proof; no image output."""
from pathlib import Path
import hashlib,json,struct
from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
from unicorn import Uc,UC_ARCH_ARM,UC_MODE_THUMB,UC_MODE_MCLASS,UC_HOOK_CODE,UC_HOOK_MEM_READ
from unicorn.arm_const import *
HERE=Path(__file__).resolve().parent;ROOT=HERE.parents[2];BIAS=0x825fb0
PIN='2d0f480efde36a17bdd1896020fff2a4f2b3105da72077b1d0b9664a29aaf1c2'
ENTRY,LO,HI=0x831a84,0x831a86,0x831aa2
SAVED=[UC_ARM_REG_R4,UC_ARM_REG_R5,UC_ARM_REG_R6,UC_ARM_REG_R7,UC_ARM_REG_R8,UC_ARM_REG_R9,UC_ARM_REG_R10,UC_ARM_REG_R11]
def execute(raw,patched,steps,delta,mode,flags):
 cpu=Uc(UC_ARCH_ARM,UC_MODE_THUMB|UC_MODE_MCLASS);cpu.mem_map(0x820000,0x30000);cpu.mem_write(BIAS,raw)
 cpu.mem_map(0x200000,0x10000);cpu.mem_map(0x1000,0x1000)
 cpu.mem_write(0x207c00,b'\x37'*(0x20ec00-0x207c00))
 cpu.mem_write(0x20bb14,struct.pack('<I',steps));cpu.mem_write(0x20dd6c,struct.pack('<H',100))
 cpu.mem_write(0x20ba2c,bytes([mode]));cpu.mem_write(0x202f80,b'\x5a'*32);cpu.mem_write(0x203000,b'\xa6'*32)
 cpu.reg_write(UC_ARM_REG_R0,delta)
 for i,r in enumerate((UC_ARM_REG_R1,UC_ARM_REG_R2,UC_ARM_REG_R3,UC_ARM_REG_R12)):cpu.reg_write(r,0x12340001+i)
 before=[0xa5000000+i for i in range(8)]
 for r,v in zip(SAVED,before):cpu.reg_write(r,v)
 cpu.reg_write(UC_ARM_REG_SP,0x203000);cpu.reg_write(UC_ARM_REG_LR,0x1001);cpu.reg_write(UC_ARM_REG_APSR,flags)
 if patched:cpu.mem_write(ENTRY,bytes.fromhex('7047'));cpu.mem_write(LO,b'\xa5'*(HI-LO))
 reached=[];history=[]
 def overlap(a,n):return a<HI and a+n>LO
 def read(c,access,a,n,v,_):
  if patched:assert not overlap(a,n),'Poisoned producer read'
 def hook(c,a,n,_):
  if patched:assert not overlap(a,n),'Poisoned producer execution'
  if a in (0x83316a,0x83317a):reached.append(a);c.emu_stop();return
  if a==0x83fc30:history.append([c.reg_read(UC_ARM_REG_R0),c.reg_read(UC_ARM_REG_R1)])
  assert any(x<=a<z for x,z in ((0x83315e,0x83316a),(ENTRY,HI),(0x8317e6,0x8317e8),(0x83fc30,0x83fc70),(0x83e8fc,0x83e916))),'Unexpected code '+hex(a)
 cpu.hook_add(UC_HOOK_CODE,hook);cpu.hook_add(UC_HOOK_MEM_READ,read);cpu.emu_start(0x83315f,0,count=300)
 assert reached==([0x83317a] if mode==2 else [0x83316a])
 assert cpu.reg_read(UC_ARM_REG_SP)==0x203000 and [cpu.reg_read(r) for r in SAVED]==before
 assert bytes(cpu.mem_read(0x202f80,32))==b'\x5a'*32 and bytes(cpu.mem_read(0x203000,32))==b'\xa6'*32
 assert cpu.reg_read(UC_ARM_REG_R0)==mode
 assert history==([] if patched else [[1,delta]])
 assert struct.unpack('<I',cpu.mem_read(0x20bb14,4))[0]==(steps if patched else min(steps+delta,99999))
 assert struct.unpack('<H',cpu.mem_read(0x20dd6c,2))[0]==(100 if patched else (100+delta)&65535)
 state=bytearray(cpu.mem_read(0x207c00,0x20ec00-0x207c00))
 for a,n in ((0x20bb14,4),(0x20dd6c,2)):state[a-0x207c00:a-0x207c00+n]=bytes(n)
 return dict(next_pc=reached[0],r0=cpu.reg_read(UC_ARM_REG_R0),nzcv=cpu.reg_read(UC_ARM_REG_APSR)&0xf0000000,state=state.hex())
def main():
 raw=(ROOT/'firmware/original/R11C_1304/RT11C_1.00.17_251215.bin').read_bytes();assert hashlib.sha256(raw).hexdigest()==PIN
 get=lambda a,n:raw[a-BIAS:a-BIAS+n]
 assert get(ENTRY,2).hex()=='5849' and get(0x83315e,4).hex()=='fef791fc'
 assert get(0x833162,8).hex()=='fe480078022807d0' and get(0x8317e6,2).hex()=='10bd'
 cases=[]
 for steps,delta in ((0,0),(100,7),(99990,20),(99999,65535)):
  for mode in (0,1,2,3,255):
   for flags in (0,0xf0000000):
    a=execute(raw,False,steps,delta,mode,flags);b=execute(raw,True,steps,delta,mode,flags);assert a==b
    cases.append(dict(steps=steps,delta=delta,mode=mode,initial_nzcv=hex(flags),same_retained_state_saved_registers_sp_redzones_and_next_branch=True))
 refs=json.loads((HERE/'producer-reference-map.json').read_text())
 assert refs['stock_sha256']==PIN
 p=refs['selected_producer'];assert p['incoming_branch_encodings']==[['0x831a94','bls','0x831a98'],['0x83315e','bl','0x831a84']]
 assert not p['address_words_at_any_byte_alignment'] and not p['adr_encodings']
 branches=[];words=[];adrs=[];md=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
 for off in range(len(raw)):
  a=BIAS+off
  if off+4<=len(raw):
   w=struct.unpack_from('<I',raw,off)[0]
   if ENTRY<=w&~1<HI:words.append([hex(a),hex(w)])
  if off<0x450 or a&1 or off+2>len(raw):continue
  h=struct.unpack_from('<H',raw,off)[0];i=next(md.disasm(raw[off:off+4],a),None)
  if h&0xf800==0xa000:
   t=((a+4)&~3)+4*(h&255)
   if ENTRY<=t<HI:adrs.append([hex(a),hex(t)])
  if i and i.mnemonic.startswith('b') and i.mnemonic not in ('bx','blx','bkpt','bics') and i.op_str.startswith('#'):
   t=int(i.op_str[1:],16)
   if ENTRY<=t<HI:branches.append([hex(a),i.mnemonic,hex(t)])
 assert branches==p['incoming_branch_encodings'] and not words and not adrs
 guards=[dict(address=hex(a),expected=get(a,n).hex()) for a,n in ((ENTRY-4,4),(HI,8),(0x831be8,24),(0x8317e6,2),(0x83fc30,68),(0x83315e,28))]
 result=dict(stock_sha256=PIN,checker_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),reference_receipt_sha256=hashlib.sha256((HERE/'producer-reference-map.json').read_bytes()).hexdigest(),comparison_pairs=len(cases),native_executions=2*len(cases),cases=cases,required_entry_patch=dict(address=hex(ENTRY),expected='5849',replacement='7047'),overwrite_range=dict(start=hex(LO),end_exclusive=hex(HI),bytes=HI-LO,sha256=hashlib.sha256(get(LO,HI-LO)).hexdigest()),capacity_if_start_aligned4=HI-((LO+3)&~3),conservative_four_aligned_capacity=(HI-((LO+3)&~3))&~3,unchanged_guards=guards,excluded_shared=dict(literals=['0x831be8','0x831bfc'],epilogue='0x8317e6',history_helper='0x83fc30'),qualified_for_offline_packing_tests=True,requires_root_review=True,partial_step_retirement_only=True,menu_skip_not_implemented=True,larger_step_only_algorithm_qualified=False,static_limit='Observed direct branch/ADR/byte-aligned word closure; arbitrary computed ingress not globally disproved',substitutions=['all RAM/input synthetic; no producer/lifecycle assumptions','execution begins at actual BL83315e and stops before next unrelated call; no peripheral or ROM code'],firmware_image_created=False,canonical_changes=False,hardware_tested=False,flash_ready=False)
 (HERE/'retirement-checks.json').write_text(json.dumps(result,indent=2)+'\n')
 print('PASS:40 original/stub comparison pairs,80 native executions,poisoned28B interiors;offline proposal only')
if __name__=='__main__':main()
