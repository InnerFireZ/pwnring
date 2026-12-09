#!/usr/bin/env python3
"""Bounded original step producer/shared aggregation fixtures; no firmware edits."""
from pathlib import Path
import hashlib,json,struct
from unicorn import Uc,UC_ARCH_ARM,UC_MODE_THUMB,UC_MODE_MCLASS,UC_HOOK_CODE,UC_HOOK_MEM_WRITE
from unicorn.arm_const import *
HERE=Path(__file__).resolve().parent;ROOT=HERE.parents[2];BIAS=0x825fb0
PIN='2d0f480efde36a17bdd1896020fff2a4f2b3105da72077b1d0b9664a29aaf1c2'
SAVED=[UC_ARM_REG_R4,UC_ARM_REG_R5,UC_ARM_REG_R6,UC_ARM_REG_R7,UC_ARM_REG_R8,UC_ARM_REG_R9,UC_ARM_REG_R10,UC_ARM_REG_R11]
def main():
 raw=(ROOT/'firmware/original/R11C_1304/RT11C_1.00.17_251215.bin').read_bytes();assert hashlib.sha256(raw).hexdigest()==PIN
 assert raw[0x831a84-BIAS:0x831aa2-BIAS].hex()=='584910b50c314a685b4b12184a609a4200d94b60014601200ef0c8f8a1e6'
 cases=[];aggregates=[]
 for kind in ('producer','aggregate'):
  for initial,delta,answer in ((0,1,0),(100,7,0x12345678),(99990,20,1),(99999,0,0xffffffff)) if kind=='producer' else ((i,0,0) for i in range(4)):
   cpu=Uc(UC_ARCH_ARM,UC_MODE_THUMB|UC_MODE_MCLASS);cpu.mem_map(0x820000,0x30000);cpu.mem_write(BIAS,raw)
   cpu.mem_map(0x200000,0x10000);cpu.mem_map(0x1000,0x40000)
   cpu.mem_write(0x20bb04,b'\x5a'*100);calls=[];writes=[]
   def put(a,v):cpu.mem_write(a,struct.pack('<I',v))
   if kind=='producer':put(0x20bb14,initial);args=(delta,0xdeadbeef,0,0);entry=0x831a84
   else:
    # Shared aggregator modes use four independent current-minus-previous fields.
    for a,v in ((0x20bb14,100),(0x20bb18,30),(0x20bb40,300),(0x20bb44,100),(0x20bb2c,70),(0x20bb30,60),(0x20bb24,80),(0x20bb28,50)):put(a,v)
    cpu.mem_write(0x202000,bytes(64));cpu.mem_write(0x202100,bytes(16));args=(initial,0x202000,60,0x202100);entry=0x831afe
   state=bytes(cpu.mem_read(0x20bb04,100))
   for r,v in zip((UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_R2,UC_ARM_REG_R3),args):cpu.reg_write(r,v)
   before=[0xa5000000+i for i in range(8)]
   for r,v in zip(SAVED,before):cpu.reg_write(r,v)
   cpu.reg_write(UC_ARM_REG_SP,0x203000);cpu.reg_write(UC_ARM_REG_LR,0x1001)
   cpu.mem_write(0x202f80,b'\x5a'*32);cpu.mem_write(0x203000,b'\xa6'*32)
   def ret(v=0):cpu.reg_write(UC_ARM_REG_R0,v);cpu.reg_write(UC_ARM_REG_PC,cpu.reg_read(UC_ARM_REG_LR))
   def hook(c,a,n,_):
    if a==0x1000:c.emu_stop();return
    if a==0x83fc30:
     calls.append([c.reg_read(UC_ARM_REG_R0),c.reg_read(UC_ARM_REG_R1)]);ret(answer);return
    if a in (0x8285c6,0x8285d6,0x829832):ret(0);return
    if a in (0x83d57e,0x83d592):
     q=c.reg_read(UC_ARM_REG_R0);d=c.reg_read(UC_ARM_REG_R1);assert d
     c.reg_write(UC_ARM_REG_R0,q//d);c.reg_write(UC_ARM_REG_R1,q%d);c.reg_write(UC_ARM_REG_PC,c.reg_read(UC_ARM_REG_LR));return
    spans=((0x831a84,0x831aa2),(0x8317e6,0x8317e8)) if kind=='producer' else ((0x831afe,0x831be8),(0x831c00,0x831c0c))
    assert any(x<=a<z for x,z in spans),'Unexpected code '+hex(a)
   def write(c,access,a,n,v,_):writes.append([a,n,v])
   cpu.hook_add(UC_HOOK_CODE,hook);cpu.hook_add(UC_HOOK_MEM_WRITE,write);cpu.emu_start(entry|1,0,count=1000)
   assert cpu.reg_read(UC_ARM_REG_PC)==0x1000 and cpu.reg_read(UC_ARM_REG_SP)==0x203000
   assert [cpu.reg_read(r) for r in SAVED]==before
   assert bytes(cpu.mem_read(0x202f80,32))==b'\x5a'*32 and bytes(cpu.mem_read(0x203000,32))==b'\xa6'*32
   if kind=='producer':
    expected=min(initial+delta,99999);changed=bytearray(state);struct.pack_into('<I',changed,16,expected)
    assert bytes(cpu.mem_read(0x20bb04,100))==changed and calls==[[1,delta]] and cpu.reg_read(UC_ARM_REG_R0)==answer
    assert all(0x202fa0<=a and a+n<=0x203000 or a==0x20bb14 and n==4 for a,n,_ in writes)
    cases.append(dict(initial_steps=initial,delta=delta,expected_steps=expected,history_call=[1,delta],substituted_history_return=hex(answer),returned_r0=hex(cpu.reg_read(UC_ARM_REG_R0)),only_step_word_changed=True,sp_callees_redzones_preserved=True))
   else:
    value=struct.unpack('<I',cpu.mem_read(0x202000,4))[0];assert value==(70,200,10,30)[initial]
    assert bytes(cpu.mem_read(0x20bb04,100))==state
    assert all(0x202fa0<=a and a+n<=0x203000 or 0x202000<=a and a+n<=0x202040 or 0x202100<=a and a+n<=0x202110 for a,n,_ in writes)
    aggregates.append(dict(mode=initial,current_minus_previous=value,step_object_unchanged=True,sp_callees_redzones_preserved=True))
 report=dict(stock_sha256=PIN,checker_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),producer_cases=cases,shared_aggregation_cases=aggregates,actual_producer_entry='0x831a84',producer_code_bytes=30,producer_known_incoming_bl='0x83315e',producer_return_depends_on_unqualified_history_helper=True,qualified_reclaim_bytes=0,substitutions=['all RAM and input synthetic','history helper83fc30 records type1/delta and returns supplied values; no body analysis','calendar/time8285c6/8285d6 and history lookup829832 return0 in aggregator cases','division boundaries model unsigned quotient/remainder; no native ROM execution'],firmware_modified=False,hardware_tested=False,flash_ready=False)
 (HERE/'producer-checks.json').write_text(json.dumps(report,indent=2)+'\n')
 print('PASS:4 actual step-producer ABI cases and4 shared multi-mode aggregation cases;0 qualified reclaim bytes')
if __name__=='__main__':main()
