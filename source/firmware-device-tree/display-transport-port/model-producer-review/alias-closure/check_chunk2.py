#!/usr/bin/env python3
"""Five ordinary alias units; no external timer/ADC/power/notification bodies."""
from pathlib import Path
import hashlib,importlib.util,json,struct
from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
from unicorn import UC_HOOK_CODE,UC_HOOK_MEM_WRITE
from unicorn.arm_const import UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_PC
HERE=Path(__file__).resolve().parent;BIAS=0x825fb0
spec=importlib.util.spec_from_file_location('alias2_fixture',HERE.parents[1]/'check_native_transport.py');f=importlib.util.module_from_spec(spec);spec.loader.exec_module(f)
UNITS=[(0x83091e,0x830920,'no-op pointer consumer'),(0x828bfe,0x828c12,'timer registration'),(0x8289b6,0x8289fa,'initial numeric estimator'),(0x8289fa,0x828b56,'ordinary periodic numeric estimator'),(0x8288a8,0x8288b2,'startup read site')]
def sha(b):return hashlib.sha256(b).hexdigest()
def main():
 raw=f.ORIGINAL.read_bytes();assert sha(raw)==f.PIN;read=lambda a,n:raw[a-BIAS:a-BIAS+n]
 ram,boot,_=f.stock.initialize(raw);md=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
 persistent=struct.unpack('<I',read(0x828ae8,4))[0];assert persistent==0x2089a4
 assert read(0x83091e,2).hex()=='7047'
 cases=[]
 def setup(charging=0,old=50,prediction=40,stored=50,ready=0):
  c=f.stock.setup(raw,ram,boot);guard=f.seed(c);events=[];c.mem_write(0x209a98,b'\x5a'*40);c.mem_write(0x209aa4,bytes([0xa0|charging]));c.mem_write(0x209aa6,bytes(2))
  c.mem_write(0x209ab0,bytes([old]));c.mem_write(0x209ab2,bytes([4,0]));c.mem_write(persistent+12,bytes([stored]));c.mem_write(0x209a9d,b'\x77')
  def store(cpu,access,a,size,value,user):
   if 0x209a98<=a<0x209ac0:events.append(dict(kind='store',pc=hex(cpu.reg_read(UC_ARM_REG_PC)),address=hex(a),size=size,value=value))
  def hook(cpu,a,size,user):
   if a==0x1000:cpu.emu_stop();return
   results={0x82890e:3000,0x82894c:prediction,0x829244:ready,0x829312:0,0x83df7e:0,0x83d9d0:0,0x83dee4:300}
   if a in results:events.append(dict(kind='opaque_numeric_query',pc=hex(a)));f.returned(cpu,results[a]);return
   if a in (0x82c7c2,0x827128):events.append(dict(kind='opaque_notification',pc=hex(a),arg0=cpu.reg_read(UC_ARM_REG_R0)));f.returned(cpu);return
   if a==0x829c90:
    args=[cpu.reg_read(r) for r in f.REGS];assert args==[0x209aa0,0x8289b7,400,0]
    events.append(dict(kind='timer_registration_boundary',args=args));f.returned(cpu,1);return
   if a in (0x827db8,0x82759e):raise AssertionError('Outside selected numeric paths; power boundary not followed '+hex(a))
   if a<0x40000:raise AssertionError('Unexpected external helper '+hex(a))
   assert a not in (0x83af72,0x83b3f6,0x83b39c,0x83b32a),hex(a)
  c.hook_add(UC_HOOK_CODE,hook);c.hook_add(UC_HOOK_MEM_WRITE,store);return c,guard,events
 # Entry itself executes; there is no substitution at83091e.
 c,g,e=setup();before=bytes(c.mem_read(0x209a98,40));f.stock.call(c,0x83091e,17,0x209a9c,23,29);f.preserved(c,g)
 assert not e and bytes(c.mem_read(0x209a98,40))==before
 assert [c.reg_read(r) for r in f.REGS]==[17,0x209a9c,23,29]
 cases.append(dict(unit='83091e actual BXLR',args_unchanged=True,no_state_access=True,events=e,passed=True))
 c,g,e=setup();before=bytes(c.mem_read(0x209a98,40));f.stock.call(c,0x828bfe);f.preserved(c,g)
 assert len(e)==1 and e[0]['kind']=='timer_registration_boundary' and bytes(c.mem_read(0x209a98,40))==before
 cases.append(dict(unit='828bfe timer registration',callback_body_not_run=True,events=e,passed=True))
 for kind,charging,old,prediction,stored,ready in [('initial',0,50,50,50,0),('initial',1,50,10,55,0),('periodic',0,50,40,50,0),('periodic',0,40,80,40,0),('periodic',0,10,80,10,0),('periodic',1,50,60,50,0),('periodic',1,70,60,70,0)]:
  c,g,e=setup(charging,old,prediction,stored,ready);flag=c.mem_read(0x209aa4,1)[0]
  f.stock.call(c,0x8289b6 if kind=='initial' else 0x8289fa);f.preserved(c,g)
  assert c.mem_read(0x209aa4,1)[0]==flag and not any(x.get('address')=='0x209aa4' for x in e)
  allowed={0x209aa6,0x209ab0,0x209ab2,0x209ab3,0x209a9d,0x209a9e}
  assert all(int(x['address'],16) in allowed for x in e if x['kind']=='store')
  cases.append(dict(unit=kind+' estimator',charging_bit=charging,old=old,prediction=prediction,stored=stored,events=e,charging_flag_preserved=True,passed=True))
 # Fifth unit consumes its only charging-base pointer in a byte load, before a branch.
 instructions=list(md.disasm(read(0x8288a8,10),0x8288a8));assert [(i.mnemonic,i.op_str) for i in instructions][-3:]==[('ldrb','r0, [r0]'),('cmp','r0, #0'),('beq','#0x8288d0')]
 funcs=[];listing=[]
 for a,z,role in UNITS:
  funcs.append(dict(start=hex(a),end_exclusive=hex(z),role=role,sha256=sha(read(a,z-a))))
  # Explicitly exclude the periodic function's inline literal island.
  spans=[(a,0x828ab0),(0x828af4,z)] if a==0x8289fa else [(a,z)]
  for x,y in spans:
   ins=list(md.disasm(read(x,y-x),x));assert sum(i.size for i in ins)==y-x
   listing.extend(f'{i.address:08x} {i.bytes.hex():8} {i.mnemonic:7} {i.op_str}' for i in ins)
 refs={a:dict(branches=[],words=[]) for a in (0x83091e,0x828bfe,0x8289b6,0x8289fa)}
 for off in range(len(raw)-3):
  a=BIAS+off;word=struct.unpack_from('<I',raw,off)[0]
  for entry in refs:
   if word in(entry,entry|1):refs[entry]['words'].append(hex(a))
  if off<0x450 or off&1:continue
  i=next(md.disasm(raw[off:off+4],a),None)
  if i and i.mnemonic in('b','bl'):
   for entry in refs:
    if i.op_str==f'#{hex(entry)}':refs[entry]['branches'].append(hex(a))
 inputs=[Path(__file__),HERE/'chunk1-checks.json',HERE.parent/'producer-checks.json']
 result=dict(stock_sha256=f.PIN,five_units=funcs,native_cases=cases,native_case_count=len(cases),fifth_site_static_only=True,references={hex(a):r for a,r in refs.items()},
  newly_classified_charging_base_loads=['0x8288a8','0x8289bc','0x828a00','0x828a1c','0x828a30','0x828a64','0x828bfe'],remaining_observed_charging_base_loads=[],
  structure_pointer_escape83091e_resolved='Actual2-byte BXLR preserves args, touches no state, invokes no callbacks',
  finite_literal_family_direct_flag_writers=['828cec bit0 RMW','828bf6 memclr209aa4/16'],
  config_aliases_deferred=True,source_hashes={str(p):sha(p.read_bytes()) for p in inputs},
  substitutions=['82890e raw measurement,82894c numeric conversion,829244/829312 readiness queries modeled without bodies',
   'Floating helper returns at83df7e/83d9d0/83dee4 controlled for one accumulator path; implementations not followed',
   '829c90 timer registration and82c7c2/827128 notifications record args and return',
   'Power-query/action boundaries827db8/82759e fail closed and are never entered'],
  all_global_writers_proved=False,hooks_installed=False,canonical_changes=False,device_calls=0,flash_ready=False)
 (HERE/'chunk2-checks.json').write_text(json.dumps(result,indent=2)+'\n');(HERE/'chunk2-functions.txt').write_text('\n'.join(listing)+'\n')
 print('PASS',len(cases),'native cases plus fifth static read site; all pending literal-family aliases classified locally.')
if __name__=='__main__':main()
