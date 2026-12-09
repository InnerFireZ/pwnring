#!/usr/bin/env python3
"""Bounded joint-retirement consumer semantics; no source or image changes."""
from pathlib import Path
import hashlib,json,struct
from unicorn import Uc,UC_ARCH_ARM,UC_MODE_THUMB,UC_MODE_MCLASS,UC_HOOK_CODE
from unicorn.arm_const import *
HERE=Path(__file__).resolve().parent;ROOT=HERE.parents[3];BASE=ROOT/'analysis/r11c-1304-stock';BIAS=0x825fb0
PIN='2d0f480efde36a17bdd1896020fff2a4f2b3105da72077b1d0b9664a29aaf1c2'
SAVED=[UC_ARM_REG_R4,UC_ARM_REG_R5,UC_ARM_REG_R6,UC_ARM_REG_R7,UC_ARM_REG_R8,UC_ARM_REG_R9,UC_ARM_REG_R10,UC_ARM_REG_R11]
def main():
 raw=(ROOT/'firmware/original/R11C_1304/RT11C_1.00.17_251215.bin').read_bytes();assert hashlib.sha256(raw).hexdigest()==PIN
 contracts=[BASE/'gesture-reclaim-review/trajectory-reclaim-contract.json',BASE/'legacy-hid-retirement/retirement-contract.json',BASE/'legacy-hid-retirement/sender-reclaim-review/sender-contract.json']
 cases=[]
 def run(entry,value=0,link=0,flag=0,delta=0):
  cpu=Uc(UC_ARCH_ARM,UC_MODE_THUMB|UC_MODE_MCLASS);cpu.mem_map(0x820000,0x30000);cpu.mem_write(BIAS,raw)
  cpu.mem_map(0x200000,0x10000);cpu.mem_map(0x1000,0x1000)
  cpu.mem_write(0x20bb48,struct.pack('<I',100));cpu.mem_write(0x20dd68,struct.pack('<I',200));cpu.mem_write(0x20bb34,struct.pack('<I',value))
  cpu.mem_write(0x20bd94,bytes([flag]));cpu.mem_write(0x20dbde,bytes([value&255]))
  cpu.reg_write(UC_ARM_REG_R0,delta)
  before=[0xa5000000+i for i in range(8)]
  for r,v in zip(SAVED,before):cpu.reg_write(r,v)
  cpu.reg_write(UC_ARM_REG_SP,0x203000);cpu.reg_write(UC_ARM_REG_LR,0x1001)
  cpu.mem_write(0x202f80,b'\x5a'*32);cpu.mem_write(0x203000,b'\xa6'*32)
  history=[]
  def hook(c,a,n,_):
   if a==0x1000:c.emu_stop();return
   if a==0x82d322:c.reg_write(UC_ARM_REG_R0,link);c.reg_write(UC_ARM_REG_PC,c.reg_read(UC_ARM_REG_LR));return
   if a==0x83fc30:history.append([c.reg_read(UC_ARM_REG_R0),c.reg_read(UC_ARM_REG_R1)])
   assert any(x<=a<z for x,z in ((0x8316fa,0x831710),(0x833722,0x83373e),(0x840724,0x840728),(0x83f5b4,0x83f5c4),(0x831aa2,0x831aaa),(0x83fc30,0x83fc70),(0x83e8fc,0x83e916))),'Unexpected code '+hex(a)
  cpu.hook_add(UC_HOOK_CODE,hook);cpu.emu_start(entry|1,0,count=300)
  assert cpu.reg_read(UC_ARM_REG_PC)==0x1000 and cpu.reg_read(UC_ARM_REG_SP)==0x203000
  assert [cpu.reg_read(r) for r in SAVED]==before
  assert bytes(cpu.mem_read(0x202f80,32))==b'\x5a'*32 and bytes(cpu.mem_read(0x203000,32))==b'\xa6'*32
  if entry==0x8316fa:
   assert struct.unpack('<I',cpu.mem_read(0x20bb48,4))[0]==100+delta
   assert struct.unpack('<I',cpu.mem_read(0x20dd68,4))[0]==200+delta and history==[[0,delta]]
   expected=200+delta
  elif entry==0x833722:expected=int(not link or not flag)
  elif entry==0x840724:expected=0
  elif entry==0x83f5b4:expected=int(value>=125)
  else:expected=value
  assert cpu.reg_read(UC_ARM_REG_R0)==expected
  cases.append(dict(entry=hex(entry),value=value,link_result_substituted=link,flag=flag,delta=delta,returned_r0=expected,history_call=history,saved_registers_sp_redzones_preserved=True))
 for delta in (0,1,7):run(0x8316fa,delta=delta)
 for link in (0,1):
  for flag in (0,1):run(0x833722,link=link,flag=flag)
 for value in (0,1,0x12345678):run(0x840724,value=value,delta=value)
 for value in (0,124,125,255):run(0x83f5b4,value=value)
 for value in (0,1,0x12345678):run(0x831aa2,value=value)
 report=dict(stock_sha256=PIN,checker_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),retirement_contracts_sha256={str(p.relative_to(ROOT)):hashlib.sha256(p.read_bytes()).hexdigest() for p in contracts},native_cases=len(cases),cases=cases,constant_zero840724_proved=True,accumulator8316fa=dict(primary_word='0x20bb48',history_word='0x20dd68',history_type=0,semantic_feature='unqualified'),gate833722='returns0 only if supplied link result is nonzero and byte20bd94 is nonzero',threshold83f5b4='returns1 iff byte20dbde>=125; read only',getter831aa2='reads word20bb34, distinct from both step20bb14 and accumulator20bb48',joint_retirement_ownership_closed=False,qualified_additional_reclaim_bytes=0,substitutions=['all RAM/input synthetic','82d322 link helper return supplied; no link/lifecycle body execution'],canonical_changes=False,firmware_image_created=False,hardware_tested=False,flash_ready=False)
 (HERE/'consumer-checks.json').write_text(json.dumps(report,indent=2)+'\n')
 print('PASS:17 ordinary consumer semantics/ABI cases;zero stub eliminated as blocker;0 additional qualified bytes')
if __name__=='__main__':main()
