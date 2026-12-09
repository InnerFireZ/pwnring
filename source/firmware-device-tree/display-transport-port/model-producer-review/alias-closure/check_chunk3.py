#!/usr/bin/env python3
"""Five ordinary display configuration functions; no production generation hooks."""
from pathlib import Path
import hashlib,importlib.util,json,struct
from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
from unicorn import UC_HOOK_CODE,UC_HOOK_MEM_WRITE
from unicorn.arm_const import UC_ARM_REG_R0,UC_ARM_REG_PC,UC_ARM_REG_APSR
HERE=Path(__file__).resolve().parent;BIAS=0x825fb0
spec=importlib.util.spec_from_file_location('cfg_fixture',HERE.parents[1]/'check_native_transport.py');f=importlib.util.module_from_spec(spec);spec.loader.exec_module(f)
UNITS=[(0x83ae10,0x83ae18,'configuration byte0 setter'),(0x83ae1e,0x83ae24,'configuration byte12 setter'),(0x83ae5c,0x83ae62,'brightness getter'),(0x83ae62,0x83ae8e,'time-window predicate'),(0x83aeda,0x83af3a,'configuration serializer')]
def sha(b):return hashlib.sha256(b).hexdigest()
def main():
 raw=f.ORIGINAL.read_bytes();assert sha(raw)==f.PIN;read=lambda a,n:raw[a-BIAS:a-BIAS+n]
 ram,boot,_=f.stock.initialize(raw);md=Cs(CS_ARCH_ARM,CS_MODE_THUMB);cases=[]
 def setup(config,minute=600):
  c=f.stock.setup(raw,ram,boot);guard=f.seed(c);c.mem_write(0x20dbbc,b'\x5a'*28);c.mem_write(0x20dbc0,bytes(config));c.mem_write(0x202400,b'\xa7'*16);events=[]
  def store(cpu,access,a,size,value,user):
   if 0x20dbbc<=a<0x20dbd8 or 0x2023fc<=a<0x202414:events.append(dict(pc=hex(cpu.reg_read(UC_ARM_REG_PC)),address=hex(a),size=size,value=value))
  def hook(cpu,a,size,user):
   if a==0x1000:cpu.emu_stop();return
   if a==0x8285d6:events.append(dict(boundary='8285d6 minute query',modeled_return=minute));f.returned(cpu,minute);return
   assert a not in (0x83af72,0x83b3f6,0x83b39c,0x83b32a),hex(a)
   if a<0x40000:raise AssertionError('Unexpected external '+hex(a))
  c.hook_add(UC_HOOK_CODE,hook);c.hook_add(UC_HOOK_MEM_WRITE,store);return c,guard,events
 config=bytearray([1,2,2,3,21,0,0,0])+bytearray(struct.pack('<I',0x845e61))+bytearray([0,1])+bytearray(struct.pack('<HH',480,1200))
 assert len(config)==18
 for entry,offset,pc in [(0x83ae10,0,'0x83ae14'),(0x83ae1e,12,'0x83ae20')]:
  for value in (0,1,2):
   c,g,e=setup(config);c.reg_write(UC_ARM_REG_APSR,0x90000000);before=bytes(c.mem_read(0x20dbbc,28));f.stock.call(c,entry,value);f.preserved(c,g)
   expected=bytearray(before);expected[offset+4]=value;assert bytes(c.mem_read(0x20dbbc,28))==expected
   assert e==[dict(pc=pc,address=hex(0x20dbc0+offset),size=1,value=value)] and c.reg_read(UC_ARM_REG_R0)==value
   flags=c.reg_read(UC_ARM_REG_APSR)&0xf0000000
   assert flags==((0x60000000 if value==0 else 0x20000000) if entry==0x83ae10 else 0x90000000)
   cases.append(dict(role='scalar setter',entry=hex(entry),value=value,events=e,native_r0=value,nzcv=hex(flags),passed=True))
 for value in (0,5):
  cfg=bytearray(config);cfg[2]=value;c,g,e=setup(cfg);before=bytes(c.mem_read(0x20dbbc,28));f.stock.call(c,0x83ae5c);f.preserved(c,g)
  assert c.reg_read(UC_ARM_REG_R0)==value and not e and bytes(c.mem_read(0x20dbbc,28))==before
  cases.append(dict(role='raw brightness getter',stored=value,result=value,passed=True))
 for enabled,start,end,minute,result in [(0,480,1200,600,0),(1,480,1200,479,1),(1,480,1200,480,0),(1,480,1200,1200,0),(1,480,1200,1201,1),(1,1200,480,60,0),(1,1200,480,900,1),(1,1200,480,1320,0)]:
  cfg=bytearray(config);cfg[13]=enabled;struct.pack_into('<HH',cfg,14,start,end);c,g,e=setup(cfg,minute);before=bytes(c.mem_read(0x20dbbc,28))
  f.stock.call(c,0x83ae62);f.preserved(c,g);assert c.reg_read(UC_ARM_REG_R0)==result and bytes(c.mem_read(0x20dbbc,28))==before
  assert all('boundary'in x for x in e) and len(e)==int(enabled!=0)
  cases.append(dict(role='read-only time predicate',enabled=enabled,start=start,end=end,minute=minute,result=result,events=e,passed=True))
 for mode,orientation,level,enabled,start,end in [(1,0,2,1,480,1200),(0,1,0,0,0,1439),(2,2,5,2,1320,60),(1,0,1,1,0,0)]:
  cfg=bytearray(config);cfg[0]=mode;cfg[5]=orientation;cfg[2]=level;cfg[13]=enabled;struct.pack_into('<HH',cfg,14,start,end)
  c,g,e=setup(cfg);before=bytes(c.mem_read(0x20dbbc,28));f.stock.call(c,0x83aeda,0x202400);f.preserved(c,g)
  expected=bytearray(b'\xa7'*16);expected[2:11]=bytes([1 if mode==1 else 2,2 if orientation else 1,level or 1,5,1 if enabled==1 else 2,start//60,start%60,end//60,end%60])
  assert bytes(c.mem_read(0x202400,16))==expected and bytes(c.mem_read(0x20dbbc,28))==before
  assert all(0x202402<=int(x['address'],16)<=0x20240a for x in e)
  cases.append(dict(role='caller-output serializer',input_config=cfg.hex(),output=expected.hex(),events=e,source_config_unchanged=True,passed=True))
 targets={a for a,_,_ in UNITS}|{0x83adf8,0x83ae2a,0x83ae8e};refs={a:dict(branches=[],words=[]) for a in targets}
 for off in range(len(raw)-3):
  a=BIAS+off;v=struct.unpack_from('<I',raw,off)[0]
  for target in targets:
   if v in(target,target|1):refs[target]['words'].append(hex(a))
  if off<0x450 or off&1:continue
  i=next(md.disasm(raw[off:off+4],a),None)
  if i and i.mnemonic in('b','bl'):
   for target in targets:
    if i.op_str==f'#{hex(target)}':refs[target]['branches'].append(hex(a))
 listing=[];functions=[]
 for a,z,role in UNITS:
  instructions=list(md.disasm(read(a,z-a),a));assert sum(i.size for i in instructions)==z-a
  functions.append(dict(start=hex(a),end_exclusive=hex(z),role=role,sha256=sha(read(a,z-a)),references=refs[a]))
  listing.extend(f'{i.address:08x} {i.bytes.hex():8} {i.mnemonic:7} {i.op_str}' for i in instructions)
 inputs=[Path(__file__),HERE/'chunk2-checks.json',HERE.parents[1]/'writer-closure-review/writer-checks.json',HERE.parents[1]/'resource-gate-review/resource-checks.json']
 r=dict(stock_sha256=f.PIN,five_functions=functions,native_case_count=len(cases),cases=cases,reused_setter_references={hex(a):refs[a] for a in refs if a not in {u[0] for u in UNITS}},
  remaining_config_alias_loads=['83ae0a','83ae18','83ae24','83b1a2'],
  global_stores=[dict(pc='83ae14',address='20dbc0'),dict(pc='83ae20',address='20dbcc')],serializer_destination='caller-provided R0 bytes2..10; no fixed global target',
  schedule_predicate_mutates_config=False,source_hashes={str(p):sha(p.read_bytes()) for p in inputs},
  substitutions=['8285d6 returns controlled valid minutes; body not followed','Known pure divide helper83d57e executes; no ROM or peripheral implementation'],
  hooks_installed=False,all_producer_synchronization_proved=False,canonical_changes=False,device_calls=0,flash_ready=False)
 (HERE/'chunk3-checks.json').write_text(json.dumps(r,indent=2)+'\n');(HERE/'chunk3-functions.txt').write_text('\n'.join(listing)+'\n')
 print('PASS',len(cases),'focused native configuration cases; scalar stores, predicate, caller-output serializer classified.')
if __name__=='__main__':main()
