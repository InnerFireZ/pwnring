#!/usr/bin/env python3
"""Final ordinary getter aliases and already-used numeric formatter."""
from pathlib import Path
import hashlib,importlib.util,json,struct
from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
from unicorn import UC_HOOK_CODE,UC_HOOK_MEM_WRITE
from unicorn.arm_const import UC_ARM_REG_R0,UC_ARM_REG_PC
HERE=Path(__file__).resolve().parent;BIAS=0x825fb0
s=importlib.util.spec_from_file_location('alias4',HERE.parents[1]/'check_native_transport.py');f=importlib.util.module_from_spec(s);s.loader.exec_module(f)
UNITS=[(0x83ae0a,0x83ae10,5),(0x83ae18,0x83ae1e,0),(0x83ae24,0x83ae2a,12),(0x83b1a2,0x83b1a8,1)]
def sha(b):return hashlib.sha256(b).hexdigest()
def main():
 raw=f.ORIGINAL.read_bytes();assert sha(raw)==f.PIN;ram,boot,_=f.stock.initialize(raw);cases=[]
 def setup():
  c=f.stock.setup(raw,ram,boot);g=f.seed(c);events=[];c.mem_write(0x20dbbc,b'\x5a'*28);c.mem_write(0x20dbc8,struct.pack('<I',0x845e61));c.mem_write(0x2023fc,b'\xa7'*24)
  def hook(cpu,a,size,user):
   if a==0x1000:cpu.emu_stop()
   elif a<0x40000:raise AssertionError('External boundary '+hex(a))
   assert a not in (0x83af72,0x83b3f6,0x83b39c,0x83b32a)
  def store(cpu,access,a,size,value,user):
   if 0x20dbbc<=a<0x20dbd8 or 0x2023fc<=a<0x202414:events.append(dict(pc=hex(cpu.reg_read(UC_ARM_REG_PC)),address=hex(a),size=size,value=value))
  c.hook_add(UC_HOOK_CODE,hook);c.hook_add(UC_HOOK_MEM_WRITE,store);return c,g,events
 for a,z,offset in UNITS:
  for value in (0,1,255):
   c,g,e=setup();c.mem_write(0x20dbc0+offset,bytes([value]));before=bytes(c.mem_read(0x20dbbc,28));f.stock.call(c,a);f.preserved(c,g)
   assert c.reg_read(UC_ARM_REG_R0)==value and not e and bytes(c.mem_read(0x20dbbc,28))==before
   cases.append(dict(entry=hex(a),source=hex(0x20dbc0+offset),stored=value,result=value,no_writes=True,passed=True))
 glyphs=raw[0x845e61-BIAS:0x845e61-BIAS+10]
 for value in (0,123,12345):
  c,g,e=setup();before=bytes(c.mem_read(0x20dbbc,28));f.stock.call(c,0x83af3a,0x202400,value);f.preserved(c,g);expected=bytearray(b'\xa7'*24)
  for i,digit in enumerate(reversed(str(value))):expected[10-i]=glyphs[int(digit)]
  assert bytes(c.mem_read(0x2023fc,24))==expected and bytes(c.mem_read(0x20dbbc,28))==before
  assert all(0x202402<=int(x['address'],16)<=0x202406 for x in e)
  cases.append(dict(entry='0x83af3a',value=value,events=e,source_config_unchanged=True,passed=True))
 units=[(a,z) for a,z,_ in UNITS]+[(0x83af3a,0x83af6c)];pins=[];listing=[];md=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
 for a,z in units:
  b=raw[a-BIAS:z-BIAS];ins=list(md.disasm(b,a));assert sum(i.size for i in ins)==len(b)
  pins.append(dict(start=hex(a),end_exclusive=hex(z),sha256=sha(b)));listing.extend(f'{i.address:08x} {i.bytes.hex():8} {i.mnemonic:7} {i.op_str}' for i in ins)
 inputs=[Path(__file__),HERE/'chunk3-checks.json',HERE/'chunk2-checks.json',HERE.parent/'producer-checks.json']
 r=dict(stock_sha256=f.PIN,five_functions=pins,native_case_count=len(cases),cases=cases,remaining_named_config_aliases=[],substitutions=[],pure_divide_helper_executed=True,source_hashes={str(p):sha(p.read_bytes()) for p in inputs},hooks_installed=False,transaction_synchronization_proved=False,canonical_changes=False,device_calls=0,flash_ready=False)
 (HERE/'chunk4-checks.json').write_text(json.dumps(r,indent=2)+'\n');(HERE/'chunk4-functions.txt').write_text('\n'.join(listing)+'\n')
 print('PASS15 native getter/formatter cases; four aliases read-only; no opaque boundary entered.')
if __name__=='__main__':main()
