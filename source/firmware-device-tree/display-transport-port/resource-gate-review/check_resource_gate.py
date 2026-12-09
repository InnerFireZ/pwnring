#!/usr/bin/env python3
"""Three ordinary app targets: registry, aggregate admission, config application."""
from pathlib import Path
import hashlib,importlib.util,json,struct
from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
from unicorn import UC_HOOK_CODE,UC_HOOK_MEM_READ
from unicorn.arm_const import UC_ARM_REG_R0
HERE=Path(__file__).resolve().parent;BASE=HERE.parents[1];BIAS=0x825fb0
spec=importlib.util.spec_from_file_location('resource_existing_fixture',HERE.parent/'check_native_transport.py');fixture=importlib.util.module_from_spec(spec);spec.loader.exec_module(fixture)
REGISTRY=0x20b9d8
FUNCTIONS=[(0x8307b4,0x8307c6,'operations pointer append'),(0x830832,0x830868,'aggregate slot3 admission'),(0x83ae8e,0x83aeda,'configuration record application')]
def sha(b):return hashlib.sha256(b).hexdigest()
def main():
 raw=fixture.ORIGINAL.read_bytes();assert sha(raw)==fixture.PIN;md=Cs(CS_ARCH_ARM,CS_MODE_THUMB);read=lambda a,n:raw[a-BIAS:a-BIAS+n]
 functions=[];listing=[];refs={a:dict(branches=[],words=[]) for a,_,_ in FUNCTIONS};escapes=[]
 for offset in range(len(raw)-3):
  a=BIAS+offset;word=struct.unpack_from('<I',raw,offset)[0]
  for entry in refs:
   if word in(entry,entry|1):refs[entry]['words'].append(hex(a))
  if offset<0x450 or offset&1:continue
  instruction=next(md.disasm(raw[offset:offset+4],a),None)
  for entry in refs:
   if instruction and instruction.mnemonic in('b','bl') and instruction.op_str==f'#{hex(entry)}':refs[entry]['branches'].append(hex(a))
  if instruction and instruction.mnemonic=='ldr' and '[pc, #' in instruction.op_str:
   literal=((a+4)&~3)+int(instruction.op_str.split('#')[1].split(']')[0],0)
   if literal in (0x8269cc,0x8269d0,0x8269d8):escapes.append(dict(load=hex(a),literal=hex(literal),value=hex(struct.unpack('<I',read(literal,4))[0])))
 for a,z,role in FUNCTIONS:
  instructions=list(md.disasm(read(a,z-a),a));assert sum(i.size for i in instructions)==z-a
  functions.append(dict(start=hex(a),end_exclusive=hex(z),role=role,bytes=z-a,sha256=sha(read(a,z-a)),references=refs[a]))
  listing.extend(f'{i.address:08x} {i.bytes.hex():8} {i.mnemonic:7} {i.op_str}' for i in instructions)
 assert refs[0x830832]==dict(branches=[],words=['0x8269cc'])
 assert refs[0x83ae8e]==dict(branches=['0x82acac'],words=[])
 assert list(struct.unpack('<5I',read(0x845e6c,20)))==[0x83b32b,0x83b2d5,0x83b2fb,0x83b2cd,0x83b2d1]
 assert read(0x83b2cc,8).hex()=='0120704700207047' # display slot3 true; slot4 false
 for a,target in [(0x8308b8,0x83b320),(0x8308bc,0x8307c6)]:
  instruction=next(md.disasm(read(a,4),a));assert instruction.mnemonic=='bl' and instruction.op_str==f'#{hex(target)}'
 ram,boot,_=fixture.stock.initialize(raw)
 def setup(boundaries):
  c=fixture.stock.setup(raw,ram,boot);guard=fixture.seed(c)
  def hook(cpu,a,size,user):
   if a==0x1000:cpu.emu_stop()
   elif a in boundaries:boundaries[a](cpu)
   elif a in (0x83b2d4,0x83b2fa,0x83b32a,0x83af72,0x83b3f6,0x83b39c):raise AssertionError('Unexpected pad/init/packet callback '+hex(a))
   elif a<0x40000:raise AssertionError('Unexpected external helper '+hex(a))
  c.hook_add(UC_HOOK_CODE,hook);return c,guard
 # Check1: registration appends without executing initialization/admission/pads.
 c,guard=setup({});c.mem_write(REGISTRY,bytes(32));c.mem_write(0x202400,bytes(20))
 fixture.stock.call(c,0x8307b4,0x845e6c);fixture.preserved(c,guard)
 assert bytes(c.mem_read(REGISTRY,12))==b'\x01\0\0\0'+struct.pack('<II',0x845e6c,0)
 fixture.stock.call(c,0x8307b4,0x202400);fixture.preserved(c,guard)
 assert bytes(c.mem_read(REGISTRY,16))==b'\x02\0\0\0'+struct.pack('<III',0x845e6c,0x202400,0)
 registration=dict(append_order=['0x845e6c','0x202400'],count=2,no_callback_invoked=True,passed=True)
 # Check2: the aggregate has a genuine callable veto, but display itself always admits.
 admission=[]
 cases=[(0,['display'],1,['display']),(4,['display'],0,[]),(0,['display','reject','allow'],0,['display','reject']),
        (0,['reject','display'],0,['reject']),(0,['null','allow'],1,['allow']),(0,[],1,[])]
 for gate,tables,result,expected in cases:
  seen=[]
  def system_gate(cpu):fixture.returned(cpu,gate)
  def reject(cpu):seen.append('reject');fixture.returned(cpu,0)
  def allow(cpu):seen.append('allow');fixture.returned(cpu,1)
  c,guard=setup({0x827db8:system_gate,0x850100:reject,0x850120:allow});c.mem_map(0x850000,0x1000)
  synthetic={'reject':0x202400,'allow':0x202420,'null':0x202440,'display':0x845e6c}
  for name,pointer in synthetic.items():
   if name=='display':continue
   c.mem_write(pointer,bytes(20));c.mem_write(pointer+12,struct.pack('<I',{'reject':0x850101,'allow':0x850121,'null':0}[name]))
  c.mem_write(REGISTRY,bytes(32));c.mem_write(REGISTRY,bytes([len(tables)]))
  for i,name in enumerate(tables):c.mem_write(REGISTRY+4+4*i,struct.pack('<I',synthetic[name]))
  def display_seen(cpu,a,size,user):
   if a==0x83b2cc:seen.append('display') # Execute the actual MOVS1/BXLR leaf.
  c.hook_add(UC_HOOK_CODE,display_seen);fixture.stock.call(c,0x830832);fixture.preserved(c,guard)
  assert c.reg_read(UC_ARM_REG_R0)==result and seen==expected
  admission.append(dict(gate_result=gate,registered_tables=tables,callback_order=seen,aggregate_return=result,no_pad_callback_invoked=True,passed=True))
 # Check3: exact config input offsets; no upstream transport/parser is followed.
 config=[]
 for values in [(1,1,2,1,8,30,20,45),(2,2,0,0,0,0,23,59)]:
  record=bytearray(16)
  for offset,value in zip((2,3,4,6,7,8,9,10),values):record[offset]=value
  calls=[]
  def first_setter(cpu):calls.append(['opaque_setter83ae10',cpu.reg_read(UC_ARM_REG_R0)]);fixture.returned(cpu)
  def notification(cpu):calls.append(['notification82c7c2',cpu.reg_read(UC_ARM_REG_R0)]);fixture.returned(cpu)
  c,guard=setup({0x83ae10:first_setter,0x82c7c2:notification});c.mem_write(0x202000,bytes(record));before=bytes(c.mem_read(0x20dbc0,24));reads=[]
  def input_read(cpu,access,address,size,value,user):reads.append([address-0x202000,size])
  c.hook_add(UC_HOOK_MEM_READ,input_read,begin=0x202000,end=0x20200f)
  fixture.stock.call(c,0x83ae8e,0x202000);fixture.preserved(c,guard)
  assert reads==[[i,1] for i in (2,4,3,6,7,8,9,10)]
  assert calls==[['opaque_setter83ae10',int(record[2]==1)],['notification82c7c2',17]]
  expected=bytearray(before);level=max(1,min(record[4],5));expected[2]=level;expected[3]=read(0x83b1e4+level,1)[0];expected[4]=read(0x83b1ec+level,1)[0]
  expected[5]=int(record[3]!=1);expected[8:12]=struct.pack('<I',0x845e61);expected[13]=int(record[6]==1)
  struct.pack_into('<HH',expected,14,record[7]*60+record[8],record[9]*60+record[10])
  assert bytes(c.mem_read(0x20dbc0,24))==expected and bytes(c.mem_read(0x202000,16))==record
  config.append(dict(input_record=record.hex(),read_offsets=[i[0] for i in reads],calls=calls,first_setter_body_deferred=True,
                     direct_flag=int(record[6]==1),start_minutes=record[7]*60+record[8],end_minutes=record[9]*60+record[10],passed=True))
 inputs=[Path(__file__),HERE.parent/'check_native_transport.py',HERE.parent/'writer-closure-review/writer-checks.json']
 receipt=dict(stock_sha256=fixture.PIN,selected_application_functions=functions,registration_case=registration,admission_cases=admission,config_cases=config,
    display_operations_table=dict(address='0x845e6c',callbacks=['83b32b/init','83b2d5/software-pad','83b2fb/pinmux-pad','83b2cd/always1-admission','83b2d1/always0-other']),
    initialization_order='Observed adjacent8308b8 registers display, then8308bc invokes separate index0 init dispatcher; append8307b4 itself invokes no callback',
    callback_pointer_escape_loads=escapes,config_ingress='Only observed direct caller82acac to83ae8e; upstream body/source/context deferred',
    callable_aggregate_veto_proved=True,current_display_tx_busy_check=False,pad_check_transition_atomicity_proved=False,external_dispatcher_contract_proved=False,
    substitutions=['Opaque query827db8 controlled0/4','Declared synthetic predicate callbacks return0/1','Opaque setter83ae10 and notification82c7c2 return without bodies'],
    source_hashes={str(p):sha(p.read_bytes()) for p in inputs},driver_added=False,canonical_changes=False,device_calls=0,flash_ready=False)
 (HERE/'resource-checks.json').write_text(json.dumps(receipt,indent=2)+'\n');(HERE/'three-functions.txt').write_text('\n'.join(listing)+'\n')
 print('PASS3 app targets: registry append;6 aggregate-admission cases;2 exact-config cases. Predicate-veto exists; external sequencing unqualified.')
if __name__=='__main__':main()
