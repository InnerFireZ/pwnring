#!/usr/bin/env python3
"""Bounded ordinary native owner metadata; no display/peripheral implementation."""
from pathlib import Path
import hashlib, importlib.util, json, struct
from unicorn import UC_HOOK_CODE
from unicorn.arm_const import UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2

HERE=Path(__file__).resolve().parent
spec=importlib.util.spec_from_file_location('owner_existing',HERE.parent/'check_native_transport.py')
f=importlib.util.module_from_spec(spec);spec.loader.exec_module(f)
BIAS=0x825fb0
def sha(b): return hashlib.sha256(b).hexdigest()

def main():
 raw=f.ORIGINAL.read_bytes();assert sha(raw)==f.PIN
 read=lambda a,n:raw[a-BIAS:a-BIAS+n]
 ram,boot,_=f.stock.initialize(raw)
 def execute(kind,selector=2,arg=0,value=123,counter=0,phase=0,charge=0,current=None,mutation=None):
  c=f.stock.setup(raw,ram,boot);guard=f.seed(c)
  c.mem_write(0x20dbb0,bytes(48));c.mem_write(0x20dbc0,bytes([1,selector if current is None else current,2,3,21,0,0,0])+struct.pack('<I',0x845e61))
  c.mem_write(0x20dbb4,bytes([counter,1,selector,phase,80]));c.mem_write(0x209aa4,bytes([charge]))
  frames=[];calls=[];captures=[];mutations=[];entry=bytes(c.mem_read(0x20dbb4,32))
  def hook(cpu,a,size,user):
   if a==0x1000:cpu.emu_stop();return
   if mutation=='split_config' and a==0x8387ee:
    cpu.mem_write(0x20dbc3,bytes([9,12]));mutations.append('brightness update between reads')
   if mutation in ('page_change','page_aba') and a==0x8388f2:
    cpu.mem_write(0x20dbc1,b'\x05');mutations.append('page2 to5 before getter')
   if mutation=='page_aba' and a==0x838a1a:
    cpu.mem_write(0x20dbc1,b'\x02');mutations.append('page5 to2 before submission')
   if a==0x83af72:
    p,n=[cpu.reg_read(r) for r in f.REGS[:2]];assert n==16
    frames.append(bytes(cpu.mem_read(p,n)).hex())
    captures.append(dict(current_page=cpu.mem_read(0x20dbc1,1)[0],measurement_page=cpu.mem_read(0x20dbb6,1)[0],
      active=cpu.mem_read(0x20dbb5,1)[0],phase=cpu.mem_read(0x20dbb7,1)[0],brightness=list(cpu.mem_read(0x20dbc3,2)),
      charging=cpu.mem_read(0x209aa4,1)[0]&1))
    f.returned(cpu);return
   returns={0x8285d6:value,0x827746:0,0x831a46:value,0x828b56:value,0x8358f6:1,0x835906:2,0x83590c:value,0x834158:value}
   if a in returns:calls.append(hex(a));f.returned(cpu,returns[a]);return
   if a in (0x83b184,0x83af84,0x829cbc):calls.append(hex(a));f.returned(cpu);return
   if a==0x3f8ca:
    dest,n,v=[cpu.reg_read(r) for r in f.REGS[:3]];cpu.mem_write(dest,bytes([v&255])*n);f.returned(cpu);return
   assert a not in (0x83b3f6,0x83b39c,0x83b2d4,0x83b2fa,0x83b32a),hex(a)
   if a<0x40000:raise AssertionError('Unexpected external helper '+hex(a))
  c.hook_add(UC_HOOK_CODE,hook)
  f.stock.call(c,0x8387d8 if kind=='queued' else 0x83afe6,selector,arg)
  f.preserved(c,guard)
  return dict(kind=kind,selector=selector,input_arg=arg,controlled_value=value,counter=counter,phase=phase,charging_bit=charge&1,
   entry=entry.hex(),exit=bytes(c.mem_read(0x20dbb4,32)).hex(),frames=frames,captures=captures,calls=calls,controlled_mutations=mutations,passed=True)
 queued=[execute('queued',selector=s,value=v,arg=a) for s,v,a in [(1,480,0),(1,481,0),(2,123,0),(2,124,0),(2,123,999),(3,0,0),(7,0,0),(10,0,0),(16,0,0)]]
 assert queued[0]['frames']!=queued[1]['frames']
 assert queued[2]['frames']!=queued[3]['frames'] and queued[2]['frames']==queued[4]['frames']
 assert queued[5]['captures'][0]['current_page']==3 and queued[6]['captures'][0]['current_page']==7
 periodic=[execute('periodic',selector=s,value=v,counter=n,phase=p,current=cur,charge=charge)
  for s,v,n,p,cur,charge in [(3,80,0,0,3,0),(3,80,0,1,3,0),(3,80,30,0,3,0),(3,81,30,0,3,0),(7,97,30,0,7,0),(7,98,30,0,7,0),(3,80,0,0,5,0),(3,80,0,0,3,1),(3,80,0,0,3,3)]]
 assert periodic[0]['frames']!=periodic[1]['frames']
 assert periodic[2]['frames']!=periodic[3]['frames'] and periodic[4]['frames']!=periodic[5]['frames']
 assert periodic[0]['frames']==periodic[6]['frames'] and periodic[6]['captures'][0]['measurement_page']==3 and periodic[6]['captures'][0]['current_page']==5
 assert periodic[7]['frames']==periodic[8]['frames']==[]
 assert all(bytes.fromhex(x['exit'])[1:3]==bytes(2) for x in periodic[7:])
 witnesses=[execute('queued',mutation=m) for m in ('split_config','page_change','page_aba')]
 assert bytes.fromhex(witnesses[0]['frames'][0])[8:10]==bytes([3,12])
 assert witnesses[1]['captures'][0]['current_page']==5
 assert witnesses[2]['entry']==witnesses[2]['exit'] and witnesses[2]['frames']==queued[2]['frames']
 # Charging getter is executed in periodic cases; pin exact address/bit operation.
 assert read(0x828cce,12).hex()=='104808300078c007c00f7047'
 assert struct.unpack('<I',read(0x828d10,4))[0]+8==0x209aa4
 funcs=[(0x8387d8,0x838a26,'queued formatter'),(0x83afe6,0x83b184,'periodic renderer'),(0x828cce,0x828cda,'charging bit getter')]
 paths=[Path(__file__),HERE.parent/'check_native_transport.py',HERE.parent/'resource-gate-review/resource-checks.json',HERE.parent/'caller-context-review/caller-checks.json']
 report=dict(stock_sha256=f.PIN,selected_function_pins=[dict(start=hex(a),end_exclusive=hex(z),role=r,sha256=sha(read(a,z-a))) for a,z,r in funcs],
  reused_transition_functions=['83ae8e config application','83b1a8 menu transition'],queued_cases=queued,periodic_cases=periodic,preemption_witnesses=witnesses,
  cases=len(queued)+len(periodic)+len(witnesses),source_hashes={str(p):sha(p.read_bytes()) for p in paths},
  substitutions=['Ordinary time/value/readiness getters return controlled valid data; their implementations are not followed',
   'Timer create/stop and measurement control are recorded without implementation',
   '83af72 captures and returns before UART/pad/peripheral code',
   'Three explicit RAM mutations represent possible producer interleavings; no actual scheduling/context claim'],
  installed_observer=False,authoritative_generation_proved=False,physical_completion_proved=False,canonical_changes=False,device_calls=0,flash_ready=False)
 (HERE/'model-checks.json').write_text(json.dumps(report,indent=2)+'\n')
 print('PASS',report['cases'],'focused owner/refresh/charging/preemption cases; no peripheral implementation.')
if __name__=='__main__':main()
