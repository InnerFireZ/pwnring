#!/usr/bin/env python3
"""Five new ordinary display caller sites; no ROM/peripheral implementation runs."""
from pathlib import Path
import hashlib,importlib.util,json,struct
from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
from unicorn import UC_HOOK_CODE
from unicorn.arm_const import UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_R2,UC_ARM_REG_R3,UC_ARM_REG_SP
HERE=Path(__file__).resolve().parent;BASE=HERE.parents[1];ROOT=BASE.parents[1];BIAS=0x825fb0
spec=importlib.util.spec_from_file_location('display_context_component',HERE.parent/'check_native_transport.py');fixture=importlib.util.module_from_spec(spec);spec.loader.exec_module(fixture)
SITES=[(0x827382,0x13468,'qc_app callback registration'),(0x827326,0x838a58,'qc_app loop consumes queued screen actions'),(0x838aaa,0x8387d8,'queued display branch constructs frame'),(0x838a1e,0x83af72,'formatter submits complete16-byte frame'),(0x83b19c,0x829c90,'periodic refresh registration')]
ENTRIES=[0x827348,0x8272c2,0x838a58,0x8387d8,0x83b184]
def sha(b):return hashlib.sha256(b).hexdigest()
def main():
 raw=fixture.ORIGINAL.read_bytes();assert sha(raw)==fixture.PIN;read=lambda a,n:raw[a-BIAS:a-BIAS+n];md=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
 sites=[]
 for a,target,role in SITES:
  instruction=next(md.disasm(read(a,4),a));assert instruction.mnemonic=='bl' and instruction.op_str==f'#{hex(target)}'
  sites.append(dict(address=hex(a),target=hex(target),role=role,expected=read(a,4).hex()))
 refs={a:dict(direct_branches=[],address_words=[]) for a in ENTRIES}
 for off in range(0x450,len(raw)-3,2):
  a=BIAS+off;value=struct.unpack_from('<I',raw,off)[0];instruction=next(md.disasm(raw[off:off+4],a),None)
  for entry in refs:
   if value in(entry,entry|1):refs[entry]['address_words'].append(hex(a))
   if instruction and instruction.mnemonic in('b','bl') and instruction.op_str==f'#{hex(entry)}':refs[entry]['direct_branches'].append(hex(a))
 assert refs[0x8272c2]['address_words']==['0x8273a0'] and not refs[0x8272c2]['direct_branches']
 assert refs[0x838a58]['direct_branches']==['0x827326']
 assert refs[0x8387d8]['direct_branches']==['0x838aaa']
 assert refs[0x83b184]['direct_branches']==['0x83892a','0x838964']
 assert read(0x8273a4,7)==b'qc_app\0'
 # Initialization is before the wait/dispatch loop inside the registered callback.
 for a,target in [(0x8272c8,0x827276),(0x8272b0,0x83b29e),(0x83b2be,0x83b32a)]:
  instruction=next(md.disasm(read(a,4),a));assert instruction.mnemonic=='bl' and instruction.op_str==f'#{hex(target)}'
 ram,boot,_=fixture.stock.initialize(raw)
 # Check1: actual descriptor construction, deferring every external OS helper.
 cpu=fixture.stock.setup(raw,ram,boot);guard=fixture.seed(cpu);descriptor=[];boundaries=[]
 def task_hook(c,a,size,user):
  if a==0x1000:c.emu_stop()
  elif a in (0x133ac,0x13310):boundaries.append(hex(a));fixture.returned(c,1)
  elif a==0x13468:
   handle,name,callback,arg=[c.reg_read(r) for r in fixture.REGS];stack,priority=struct.unpack('<II',bytes(c.mem_read(c.reg_read(UC_ARM_REG_SP),8)))
   assert (handle,callback,arg,stack,priority)==(0x208a48,0x8272c3,0,3584,1)
   assert bytes(c.mem_read(name,7))==b'qc_app\0'
   descriptor.append(dict(name='qc_app',callback=hex(callback),handle=hex(handle),stack=stack,priority=priority));fixture.returned(c,1)
  elif a<0x40000:raise AssertionError('Unexpected external helper '+hex(a))
 cpu.hook_add(UC_HOOK_CODE,task_hook);fixture.stock.call(cpu,0x827348);fixture.preserved(cpu,guard);assert len(descriptor)==1
 # Check2: queued cause0f -> formatter -> complete owned frame, with no UART send.
 queue_cases=[]
 for mode,pending in [(3,255),(2,255),(3,0)]:
  c=fixture.stock.setup(raw,ram,boot);guard=fixture.seed(c)
  record=struct.pack('<BBhhBBhh',pending,0,0,0,15,0,255,2)
  c.mem_write(0x20d82e,record);c.mem_write(0x208a08,bytes([mode]));c.mem_write(0x20dbc3,bytes([3,21]));frames=[];arguments=[]
  def queue_hook(cpu,a,size,user):
   if a==0x1000:cpu.emu_stop()
   elif a==0x3f848:
    d,s,n=[cpu.reg_read(r) for r in fixture.REGS[:3]];assert n==12;cpu.mem_write(d,bytes(cpu.mem_read(s,n)));fixture.returned(cpu)
   elif a==0x3f914:
    d,n=[cpu.reg_read(r) for r in fixture.REGS[:2]];assert d==0x20d82e and n==12;cpu.mem_write(d,bytes(n));fixture.returned(cpu)
   elif a==0x8387d8:arguments.append([cpu.reg_read(UC_ARM_REG_R0),cpu.reg_read(UC_ARM_REG_R1)])
   elif a==0x83af72:
    p,n=[cpu.reg_read(r) for r in fixture.REGS[:2]];assert n==16 and 0x202f00<=p<p+16<=0x203000
    frames.append(dict(pointer=hex(p),bytes=n,frame=bytes(cpu.mem_read(p,n)).hex()));fixture.returned(cpu)
   elif a<0x40000:raise AssertionError('Unexpected formatter helper '+hex(a))
  c.hook_add(UC_HOOK_CODE,queue_hook);fixture.stock.call(c,0x838a58);fixture.preserved(c,guard)
  expected=mode==3 and pending!=0
  assert arguments==([[255,2]] if expected else []) and len(frames)==int(expected)
  assert bytes(c.mem_read(0x20d82e,12))==(bytes(12) if pending else record)
  if frames:assert frames[0]['frame']=='00000000000000000315000000000000'
  queue_cases.append(dict(app_mode=mode,pending=pending,record_cause='0x0f',formatter_arguments=arguments,frames=frames,
      selector_255_tests_buffer_path_not_valid_normal_content=True,actual_switch_helper=True,peripheral_send_executed=False,passed=True))
 # Check3: actual periodic callback registration, without executing timer helper.
 timer_cases=[]
 for occupied in (False,True):
  c=fixture.stock.setup(raw,ram,boot);guard=fixture.seed(c);c.mem_write(0x20dbbc,struct.pack('<I',0x202400 if occupied else 0));seen=[]
  def timer_hook(cpu,a,size,user):
   if a==0x1000:cpu.emu_stop()
   elif a==0x829c90:
    args=[cpu.reg_read(r) for r in fixture.REGS];assert args==[0x20dbbc,0x83afe7,500,1]
    seen.append(args);fixture.returned(cpu,1)
   elif a<0x40000:raise AssertionError('Unexpected timer helper '+hex(a))
  c.hook_add(UC_HOOK_CODE,timer_hook);fixture.stock.call(c,0x83b184);fixture.preserved(c,guard)
  assert len(seen)==int(not occupied)
  timer_cases.append(dict(handle_present=occupied,registration_arguments=seen,passed=True))
 sdk=Path('/tmp/orbit-r11c-sdk-reference/vendor/realtek/BEE3_SDK_V1.4.1/sdk')
 inputs=[Path(__file__),HERE.parent/'check_native_transport.py',BASE/'runtime-port/display-pump-review/fail-closed-owner.json',BASE/'runtime-port/display-pump-review/receipt.json',BASE/'gesture-reclaim-review/check_disabled_dispatch.py',sdk/'inc/os/os_task.h',sdk/'inc/os/os_timer.h']
 spans=[(0x827348,0x827388),(0x8272c2,0x827300),(0x827314,0x827338),(0x838a58,0x838a90),(0x838aa0,0x838aae),(0x838ac2,0x838ac8),(0x8387d8,0x838800),(0x838a14,0x838a26),(0x83b184,0x83b1a2)]
 listing=[]
 for a,z in spans:
  listing.append(f'PINNED SPAN {a:08x}..{z:08x} SHA256 {sha(read(a,z-a))}')
  for i in md.disasm(read(a,z-a),a):listing.append(f'{i.address:08x} {i.bytes.hex():8} {i.mnemonic:7} {i.op_str}')
 receipt=dict(stock_sha256=fixture.PIN,new_caller_sites=sites,incoming_references={hex(a):r for a,r in refs.items()},task_descriptor=descriptor,
    deferred_os_boundaries=boundaries,queue_cases=queue_cases,timer_cases=timer_cases,
    proven_observation_boundary='838a1e supplies16 stack-owned bytes before common orientation/send; distinguish from custom-source rendering',
    context_scope='qc_app task-style callback descriptor and its foreground consumer chain established; opaque OS implementation/IPSR and refresh callback context not executed',
    arbitration_installed=False,all_indirect_writers_disproved=False,physical_completion_proved=False,
    source_hashes={str(p):sha(p.read_bytes()) for p in inputs},new_driver_code=False,production_changes=False,device_calls=0,flash_ready=False)
 (HERE/'caller-checks.json').write_text(json.dumps(receipt,indent=2)+'\n');(HERE/'five-sites.txt').write_text('\n'.join(listing)+'\n')
 print('PASS5 pinned caller sites; task descriptor;3 queued-frame/gate cases;2 timer registrations. No peripheral/ROM implementation executed.')
if __name__=='__main__':main()
