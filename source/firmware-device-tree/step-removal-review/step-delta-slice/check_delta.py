#!/usr/bin/env python3
"""Actual pending-step emitter slice; derived helper contracts remain explicit gaps."""
from pathlib import Path
import hashlib,json,struct
from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
from unicorn import Uc,UC_ARCH_ARM,UC_MODE_THUMB,UC_MODE_MCLASS,UC_HOOK_CODE,UC_HOOK_MEM_WRITE
from unicorn.arm_const import *
HERE=Path(__file__).resolve().parent;ROOT=HERE.parents[3];BIAS=0x825fb0
PIN='2d0f480efde36a17bdd1896020fff2a4f2b3105da72077b1d0b9664a29aaf1c2'
SAVED=[UC_ARM_REG_R4,UC_ARM_REG_R5,UC_ARM_REG_R6,UC_ARM_REG_R7,UC_ARM_REG_R8,UC_ARM_REG_R9,UC_ARM_REG_R10,UC_ARM_REG_R11]
def main():
 raw=(ROOT/'firmware/original/R11C_1304/RT11C_1.00.17_251215.bin').read_bytes();assert hashlib.sha256(raw).hexdigest()==PIN
 assert raw[0x83f0b0-BIAS:0x83f0b2-BIAS].hex()=='2870' and raw[0x83f0c2-BIAS:0x83f0c4-BIAS].hex()=='2870'
 cases=[]
 for name,count,carry,delta,expected,expected_helpers in [('no emission',0,0,0,5,[]),('first accepted batch',2,0,1,8,[0x83eb20,0x83f8e8]),('steady accepted batch',3,2,1,8,[0x83eb20,0x83f8e8])]:
  cpu=Uc(UC_ARCH_ARM,UC_MODE_THUMB|UC_MODE_MCLASS);cpu.mem_map(0x820000,0x30000);cpu.mem_write(BIAS,raw);cpu.mem_map(0x200000,0x10000);cpu.mem_map(0x1000,0x1000)
  cpu.mem_write(0x20dbdc,bytes([5,9,33,0,18,2,3,0,0,0,0,0]));cpu.mem_write(0x20dbe8,bytes([0,count,carry,1,2,0])+bytes(26))
  cpu.mem_write(0x208598,bytes([0,0,3,0])+bytes(12))
  vectors=[(0x2085a0,0x1234),(0x2085a2,0x5678),(0x20dd38,0x89abcdef),(0x20dd3c,0x10203040),(0x20dd40,0x50607080)]
  for a,v in vectors:cpu.mem_write(a,v.to_bytes(2 if a<0x210000 and a in (0x2085a0,0x2085a2) else 4,'little'))
  original_vectors=[bytes(cpu.mem_read(a,2 if a in (0x2085a0,0x2085a2) else 4)) for a,_ in vectors]
  cpu.reg_write(UC_ARM_REG_R0,delta);before=[0xa5000000+i for i in range(8)]
  for r,v in zip(SAVED,before):cpu.reg_write(r,v)
  cpu.reg_write(UC_ARM_REG_SP,0x203000);cpu.reg_write(UC_ARM_REG_LR,0x1001);cpu.mem_write(0x202f80,b'\x5a'*32);cpu.mem_write(0x203000,b'\xa6'*32)
  calls=[];writes=[]
  def hook(c,a,n,_):
   if a==0x1000:c.emu_stop();return
   if a in (0x83eb20,0x83f8e8):
    calls.append([a,c.reg_read(UC_ARM_REG_R0)]);c.reg_write(UC_ARM_REG_R0,0x12345678);c.reg_write(UC_ARM_REG_PC,c.reg_read(UC_ARM_REG_LR));return
   assert 0x83f068<=a<0x83f0e0,'Unexpected code '+hex(a)
  def write(c,access,a,n,v,_):writes.append([a,n,v])
  cpu.hook_add(UC_HOOK_CODE,hook);cpu.hook_add(UC_HOOK_MEM_WRITE,write);cpu.emu_start(0x83f069,0,count=300)
  assert cpu.reg_read(UC_ARM_REG_PC)==0x1000 and cpu.reg_read(UC_ARM_REG_SP)==0x203000
  assert [cpu.reg_read(r) for r in SAVED]==before
  assert bytes(cpu.mem_read(0x202f80,32))==b'\x5a'*32 and bytes(cpu.mem_read(0x203000,32))==b'\xa6'*32
  assert bytes(cpu.mem_read(0x20dbdc,1))==bytes([expected]) and bytes(cpu.mem_read(0x20dbdd,2))==bytes([9,33])
  assert [a for a,_ in calls]==expected_helpers
  assert all(0x202fa0<=a and a+n<=0x203000 or 0x20dbdc<=a and a+n<=0x20dc08 for a,n,_ in writes)
  for (a,_),v in zip(vectors,original_vectors):assert bytes(cpu.mem_read(a,len(v)))==v
  cases.append(dict(case=name,initial_accepted_count=count,carry=carry,input_delta=delta,pending_steps_after=expected,derived_calls=[[hex(a),v] for a,v in calls],other_output_bytes_preserved_in_this_local_slice=True,sp_saved_registers_redzones_preserved=True))
 reset_tail=[]
 for previous_counter,expected_clear in ((78,False),(79,True)):
  cpu=Uc(UC_ARCH_ARM,UC_MODE_THUMB|UC_MODE_MCLASS);cpu.mem_map(0x820000,0x30000);cpu.mem_write(BIAS,raw);cpu.mem_map(0x200000,0x10000);cpu.mem_map(0x1000,0x40000)
  cpu.mem_write(0x20dd20,struct.pack('<I',previous_counter));cpu.mem_write(0x20dbf4,struct.pack('<I',0))
  cpu.mem_write(0x202fc0,struct.pack('<I',0x20dc08));cpu.reg_write(UC_ARM_REG_SP,0x202fc0);cpu.reg_write(UC_ARM_REG_R4,0x20dce8)
  clear_calls=[]
  def tail_hook(c,a,n,_):
   if a==0x3f918:clear_calls.append([c.reg_read(UC_ARM_REG_R0),c.reg_read(UC_ARM_REG_R1)]);c.emu_stop();return
   if a==0x83f7ee:c.emu_stop();return
   assert 0x83f7be<=a<0x83f7ee,'Unexpected tail code '+hex(a)
  cpu.hook_add(UC_HOOK_CODE,tail_hook);cpu.emu_start(0x83f7bf,0,count=100)
  assert clear_calls==([[0x20dbe8,0x15c]] if expected_clear else [])
  reset_tail.append(dict(previous_counter=previous_counter,last_timestamp=0,clear_boundary_arguments=[[hex(a),n] for a,n in clear_calls],rom_body_executed=False))
 assert all(0x20dbe8<=a and a+4<=0x20dbe8+0x15c for a in (0x20dd38,0x20dd3c,0x20dd40))
 md=Cs(CS_ARCH_ARM,CS_MODE_THUMB);calls=[]
 for off in range(0x450,len(raw)-3,2):
  i=next(md.disasm(raw[off:off+4],BIAS+off),None)
  if i and i.mnemonic=='bl' and i.op_str=='#0x83f068':calls.append(hex(i.address))
 assert calls==['0x83f3a6']
 d=dict(stock_sha256=PIN,checker_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),native_emitter_cases=cases,driver_reset_tail_cases=reset_tail,shared_clear_span=['0x20dbe8','0x20dd44'],vector_fields_inside_clear_span=['0x20dd38','0x20dd3c','0x20dd40'],actual_step_delta_writes=['0x83f0b0','0x83f0c2'],emitter_entry='0x83f068',emitter_known_direct_caller=calls,calculation_driver='0x83f5f4',dedicated_calculation_body_next='0x83f240',calculation_independence_or_retirement_qualified=False,qualified_reclaim_bytes=0,substitutions=['all RAM and input synthetic','calibration83eb20 and derived-output83f8e8 record calls and return supplied value without side effects; not full callee proof'],limits=['Actual emitter and selected reset-tail instructions execute; no native producer/sensor/ROM/device execution','Reset-tail cases stop at the clear boundary and prove passed range, not ROM clear implementation or complete driver ABI','Preserved vectors and other pending bytes are local-emitter-slice observations with explicitly substituted derived callees','Full driver also updates pending activity/status bytes and clears a span overlapping vector workspace; complete independent calculation/data closure remains open'],canonical_changes=False,firmware_image_created=False,hardware_tested=False,flash_ready=False)
 (HERE/'delta-checks.json').write_text(json.dumps(d,indent=2)+'\n')
 print('PASS:3 actual pending-step emitter paths,2 driver-reset boundary cases;source writer and shared-span coupling pinned;0 qualified algorithm bytes')
if __name__=='__main__':main()
