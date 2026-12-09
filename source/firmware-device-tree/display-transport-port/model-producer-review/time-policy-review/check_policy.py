#!/usr/bin/env python3
"""Ordinary time gate, policy predicate and immediate event callback only."""
from pathlib import Path
import hashlib,importlib.util,json,struct
from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
from unicorn import UC_HOOK_CODE,UC_HOOK_MEM_WRITE
from unicorn.arm_const import UC_ARM_REG_LR,UC_ARM_REG_PC
HERE=Path(__file__).resolve().parent;BIAS=0x825fb0
s=importlib.util.spec_from_file_location('policy_fixture',HERE.parents[1]/'check_native_transport.py');f=importlib.util.module_from_spec(s);s.loader.exec_module(f)
UNITS=[(0x83b514,0x83b53c,'event-timer admission gate'),(0x83ae62,0x83ae8e,'existing read-only time predicate'),(0x83b49a,0x83b514,'immediate event-timer callback')]
def sha(b):return hashlib.sha256(b).hexdigest()
def main():
 raw=f.ORIGINAL.read_bytes();assert sha(raw)==f.PIN;read=lambda a,n:raw[a-BIAS:a-BIAS+n];ram,boot,_=f.stock.initialize(raw)
 assert struct.unpack('<III',read(0x83b6d8,12))==(0x20858c,0x83b49b,0x20dbd4)
 def setup(mode,enabled,start,end,minute):
  c=f.stock.setup(raw,ram,boot);g=f.seed(c);events=[];now=[minute]
  c.mem_write(0x20858c,bytes(12));c.mem_write(0x20dbb4,bytes([0,1,7,0,80,1]));c.mem_write(0x20dbc0,bytes([mode,1,2,3,21,0,0,0])+struct.pack('<I',0x845e61)+bytes([0,enabled])+struct.pack('<HH',start,end));c.mem_write(0x209aa4,b'\0');c.mem_write(0x20d82e,bytes(12))
  def hook(cpu,a,size,user):
   if a==0x1000:cpu.emu_stop();return
   if a==0x8285d6:events.append(dict(kind='minute_query',minute=now[0]));f.returned(cpu,now[0]);return
   if a==0x829c90:
    args=[cpu.reg_read(r) for r in f.REGS];assert args==[0x20dbd4,0x83b49b,250,0]
    events.append(dict(kind='timer_request',args=args));f.returned(cpu,1);return
   if a==0x83b478:events.append(dict(kind='existing_deadline_boundary',result=0));f.returned(cpu,0);return
   if a in (0x8279f2,0x8358b4):events.append(dict(kind='existing_menu_boundary',pc=hex(a)));f.returned(cpu,123456 if a==0x8279f2 else 0);return
   if a==0x838aca:
    args=[cpu.reg_read(r) for r in f.REGS[:3]];assert args[0] in (15,17)
    events.append(dict(kind='native_publisher_entry',args=args))
   if a==0x3f848:
    d,src,n=[cpu.reg_read(r) for r in f.REGS[:3]];assert n==6;cpu.mem_write(d,bytes(cpu.mem_read(src,n)));f.returned(cpu);return
   if a==0x827128:events.append(dict(kind='existing_wake_boundary'));f.returned(cpu);return
   assert a not in (0x83af72,0x83b3f6,0x83b39c,0x83afc4,0x83b32a),hex(a)
   if a<0x40000:raise AssertionError('Unexpected external boundary '+hex(a))
  def store(cpu,access,a,size,value,user):
   if 0x208594<=a<=0x208596 or a in (0x20dbc1,0x20dbb5,0x20dbb6):events.append(dict(kind='store',pc=hex(cpu.reg_read(UC_ARM_REG_PC)),address=hex(a),size=size,value=value))
  c.hook_add(UC_HOOK_CODE,hook);c.hook_add(UC_HOOK_MEM_WRITE,store)
  def call(entry):c.reg_write(UC_ARM_REG_LR,0x1001);f.stock.call(c,entry);f.preserved(c,g)
  return c,events,now,call
 cases=[]
 for mode,enabled,start,end,minute,allow in [(0,1,480,1200,600,False),(1,0,480,1200,1201,True),(1,1,480,1200,479,False),(1,1,480,1200,480,True),(1,1,480,1200,600,True),(1,1,480,1200,1200,True),(1,1,480,1200,1201,False),(1,1,1200,480,60,True),(1,1,1200,480,900,False),(1,1,1200,480,1320,True)]:
  c,e,now,call=setup(mode,enabled,start,end,minute);before=bytes(c.mem_read(0x20dbc0,18));call(0x83b514)
  assert sum(x['kind']=='timer_request' for x in e)==int(allow)
  assert bytes(c.mem_read(0x208594,3))==(b'\x01\x01\0' if allow else bytes(3))
  assert bytes(c.mem_read(0x20dbc0,18))==before and c.mem_read(0x20dbb5,1)[0]==1
  assert all(x.get('address') not in ('0x20dbc1','0x20dbb5','0x20dbb6') for x in e)
  cases.append(dict(mode=mode,enabled=enabled,start=start,end=end,minute=minute,allowed=allow,events=e,normal_owner_unchanged=True,passed=True))
 # Same configuration across the boundary: rejection does not undo admission.
 c,e,now,call=setup(1,1,480,1200,1199);config=bytes(c.mem_read(0x20dbc0,18));call(0x83b514);mark=len(e);now[0]=1201;call(0x83b514)
 assert bytes(c.mem_read(0x208594,3))==b'\x01\x01\0' and len(e[mark:])==1 and e[-1]['kind']=='minute_query'
 mark=len(e);call(0x83b49a)
 assert bytes(c.mem_read(0x208594,3))==b'\x01\x01\x01' and sum(x['kind']=='timer_request' for x in e)==2
 assert not any(x['kind']=='minute_query' for x in e[mark:]) and bytes(c.mem_read(0x20dbc0,18))==config
 continuation=dict(before_minute=1199,after_minute=1201,config_unchanged=True,events=list(e),callback_continues_without_policy_requery=True,passed=True)
 # Controlled release of the local flag, not a claimed live GPIO edge.
 c.mem_write(0x208594,b'\0');mark=len(e);call(0x83b49a);release=e[mark:]
 assert c.mem_read(0x20dbc1,1)[0]==2 and c.mem_read(0x20dbb5,1)[0]==0 and bytes(c.mem_read(0x208594,3))==bytes(3)
 assert any(x.get('pc')=='0x83b228' and x.get('value')==2 for x in release)
 assert any(x.get('pc')=='0x83b1ba' and x.get('value')==0 for x in release)
 assert any(x.get('kind')=='native_publisher_entry' and x['args']==[15,2,0] for x in release)
 assert not any(x['kind']=='minute_query' for x in release)
 units=[];listing=[];md=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
 for a,z,role in UNITS:
  spans=[(a,z)];ins=list(md.disasm(read(a,z-a),a));assert sum(i.size for i in ins)==z-a
  units.append(dict(start=hex(a),end_exclusive=hex(z),role=role,sha256=sha(read(a,z-a))))
  listing.extend(f'{i.address:08x} {i.bytes.hex():8} {i.mnemonic:7} {i.op_str}' for i in ins)
 inputs=[Path(__file__),HERE.parent/'alias-closure/chunk3-checks.json',HERE.parent/'producer-checks.json']
 r=dict(stock_sha256=f.PIN,three_selected_functions=units,admission_cases=cases,continuation_case=continuation,release_case=dict(events=release,controlled_local_release=True,hits_existing_owner_sites=True,passed=True),cases=12,
  opaque_context='Gate caller83b588 and timer829c90 implementation/context not followed',substitutions=['8285d6 controlled valid minutes','829c90 timer request recorded, no actual scheduling','Known deadline83b478 returns0 for ordinary short-release path','Known menu uptime/mode/wake/copy boundaries modeled; no ROM/peripheral body'],
  time_change_itself_writes_owner=False,gate_suppresses_new_timer_admission_only=True,already_admitted_callback_rechecks_policy=False,source_hashes={str(p):sha(p.read_bytes()) for p in inputs},hooks_installed=False,canonical_changes=False,device_calls=0,flash_ready=False)
 (HERE/'policy-checks.json').write_text(json.dumps(r,indent=2)+'\n');(HERE/'three-functions.txt').write_text('\n'.join(listing)+'\n')
 print('PASS12 ordinary policy paths:10 admissions, cross-window continuation, covered menu-owner release.')
if __name__=='__main__':main()
