#!/usr/bin/env python3
"""Five ordinary alias read units; opaque call boundaries remain unresolved."""
from pathlib import Path
import hashlib,importlib.util,json,struct
from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
from unicorn import UC_HOOK_CODE,UC_HOOK_MEM_WRITE
from unicorn.arm_const import UC_ARM_REG_R0,UC_ARM_REG_R4,UC_ARM_REG_R5,UC_ARM_REG_SP,UC_ARM_REG_PC
HERE=Path(__file__).resolve().parent;BASE=HERE.parents[1];BIAS=0x825fb0
spec=importlib.util.spec_from_file_location('alias_fixture',BASE/'check_native_transport.py');f=importlib.util.module_from_spec(spec);spec.loader.exec_module(f)
UNITS=[(0x828b3a,0x828b56,'update separate byte; structure-base escape'),(0x828b56,0x828b64,'clamped separate-byte getter'),(0x828b64,0x828b74,'separate-byte setter'),(0x828b74,0x828b7e,'signed separate-halfword getter'),(0x828bec,0x828bfe,'initialization tail including16-byte clear')]
def sha(b):return hashlib.sha256(b).hexdigest()
def main():
 raw=f.ORIGINAL.read_bytes();assert sha(raw)==f.PIN;read=lambda a,n:raw[a-BIAS:a-BIAS+n];md=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
 ram,boot,_=f.stock.initialize(raw);cases=[]
 sdk=Path('/tmp/orbit-r11c-sdk-reference/vendor/realtek/BEE3_SDK_V1.4.1/sdk/board/evb/ble_peripheral/gcc/build/app.map')
 text=sdk.read_text();assert '0x0003f915                        __aeabi_memclr = 0x3f915' in text
 def setup():
  c=f.stock.setup(raw,ram,boot);guard=f.seed(c);c.mem_write(0x209a98,bytes([0x5a])*40);events=[]
  def store(cpu,access,a,size,value,user):
   if 0x209a98<=a<0x209ac0:events.append(dict(kind='native_store',pc=hex(cpu.reg_read(UC_ARM_REG_PC)),address=hex(a),size=size,value=value))
  def hook(cpu,a,size,user):
   if a==0x1000:cpu.emu_stop();return
   if a in (0x83091e,0x827128,0x82c7c2):
    events.append(dict(kind='opaque_call',pc=hex(a),args=[cpu.reg_read(r) for r in f.REGS]));f.returned(cpu);return
   if a==0x3f914:
    dest,n=[cpu.reg_read(r) for r in f.REGS[:2]];assert (dest,n)==(0x209aa4,16)
    events.append(dict(kind='documented_memclr_model',dest=hex(dest),bytes=n));cpu.mem_write(dest,bytes(n));f.returned(cpu);return
   if a<0x40000:raise AssertionError('Unexpected external helper '+hex(a))
   assert a not in (0x83af72,0x83b3f6,0x83b39c,0x83b32a),hex(a)
  c.hook_add(UC_HOOK_CODE,hook);c.hook_add(UC_HOOK_MEM_WRITE,store);return c,guard,events
 # Unit1 is an interior tail: explicitly construct its existing saved-register frame.
 for old,new in [(3,4),(4,4)]:
  c,g,e=setup();c.mem_write(0x209a9d,bytes([old]));c.mem_write(0x20240c,bytes([new]));c.reg_write(UC_ARM_REG_R5,0x202400)
  c.reg_write(UC_ARM_REG_SP,0x202fe8);c.mem_write(0x202fe8,struct.pack('<6I',0,0x12340000,0x12340001,0x12340002,0x12340003,0x1001))
  before=bytes(c.mem_read(0x209a98,40));f.stock.call(c,0x828b3a);f.preserved(c,g);after=bytes(c.mem_read(0x209a98,40));expected=bytearray(before);expected[5]=new;assert after==expected
  escape=[x for x in e if x.get('pc')=='0x83091e'];assert len(escape)==int(old!=new)
  if escape:assert escape[0]['args'][1]==0x209a9c
  cases.append(dict(unit='828b3a tail',old=old,new=new,events=e,helper_side_effects_not_proved=True,passed=True))
 for value,expected in [(42,42),(255,100)]:
  c,g,e=setup();c.mem_write(0x209ab0,bytes([value]));before=bytes(c.mem_read(0x209a98,40));f.stock.call(c,0x828b56);f.preserved(c,g)
  assert c.reg_read(UC_ARM_REG_R0)==expected and not e and bytes(c.mem_read(0x209a98,40))==before
  cases.append(dict(unit='828b56 getter',stored=value,result=expected,events=e,passed=True))
 for value in (0,42,100):
  c,g,e=setup();before=bytes(c.mem_read(0x209a98,40));f.stock.call(c,0x828b64,value);f.preserved(c,g);expected=bytearray(before);expected[24]=value
  assert bytes(c.mem_read(0x209a98,40))==expected
  assert e[0]==dict(kind='native_store',pc='0x828b6a',address='0x209ab0',size=1,value=value)
  assert e[1]['pc']=='0x82c7c2' and e[1]['args'][0]==12
  cases.append(dict(unit='828b64 setter',value=value,events=e,notification_side_effects_not_proved=True,passed=True))
 for value in (123,-3):
  c,g,e=setup();c.mem_write(0x209aa6,struct.pack('<h',value));before=bytes(c.mem_read(0x209a98,40));f.stock.call(c,0x828b74);f.preserved(c,g)
  assert c.reg_read(UC_ARM_REG_R0)==value&0xffffffff and not e and bytes(c.mem_read(0x209a98,40))==before
  cases.append(dict(unit='828b74 getter',stored=value,result=c.reg_read(UC_ARM_REG_R0),events=e,passed=True))
 c,g,e=setup();before=bytes(c.mem_read(0x209a98,40));c.reg_write(UC_ARM_REG_SP,0x202f80)
 c.mem_write(0x202ff8,struct.pack('<II',0x12340000,0x1001));f.stock.call(c,0x828bec,1);f.preserved(c,g)
 expected=bytearray(before);expected[4]=1;expected[12:28]=bytes(16)
 assert bytes(c.mem_read(0x209a98,40))==expected
 assert [x['kind'] for x in e]==['native_store','documented_memclr_model']
 cases.append(dict(unit='828bec initialization tail',events=e,charging_bit_cleared_without_setter_or_notification=True,whole_initializer_not_executed=True,passed=True))
 funcs=[];listing=[]
 for a,z,role in UNITS:
  instructions=list(md.disasm(read(a,z-a),a));assert sum(i.size for i in instructions)==z-a
  funcs.append(dict(start=hex(a),end_exclusive=hex(z),role=role,sha256=sha(read(a,z-a))))
  listing.extend(f'{i.address:08x} {i.bytes.hex():8} {i.mnemonic:7} {i.op_str}' for i in instructions)
 refs={a:dict(branches=[],words=[]) for a in (0x828b56,0x828b64,0x828b74,0x828b7e)}
 for off in range(len(raw)-3):
  a=BIAS+off;word=struct.unpack_from('<I',raw,off)[0]
  for entry in refs:
   if word in(entry,entry|1):refs[entry]['words'].append(hex(a))
  if off<0x450 or off&1:continue
  i=next(md.disasm(raw[off:off+4],a),None)
  if i and i.mnemonic in('b','bl'):
   for entry in refs:
    if i.op_str==f'#{hex(entry)}':refs[entry]['branches'].append(hex(a))
 inputs=[Path(__file__),HERE.parent/'producer-checks.json',sdk]
 result=dict(stock_sha256=f.PIN,five_read_units=funcs,cases=cases,case_count=len(cases),references={hex(a):r for a,r in refs.items()},
  classified_charging_base_loads=['0x828b3a','0x828b56','0x828b64','0x828b74','0x828bec','0x828bf0'],
  remaining_charging_alias_loads=['0x8288a8','0x8289bc','0x828a00','0x828a1c','0x828a30','0x828a64','0x828bfe'],
  new_charging_clear_call='828bf6 ->3f914:memclr(209aa4,16)',opaque_structure_base_escape='828b46 ->83091e with R1=209a9c on change',
  config_aliases_deferred_to_next_chunk=True,source_hashes={str(p):sha(p.read_bytes()) for p in inputs},
  substitutions=['Opaque83091e,827128,82c7c2 record arguments and return; their mutation/ordering contracts remain unknown',
   'SDK-mapped __aeabi_memclr at3f915 is modeled, not its ROM implementation',
   'Valid saved-register/local frames explicitly constructed for two interior-tail cases; hardware initializer head is not executed'],
  all_producer_writers_closed=False,hooks_installed=False,canonical_changes=False,device_calls=0,flash_ready=False)
 (HERE/'chunk1-checks.json').write_text(json.dumps(result,indent=2)+'\n');(HERE/'chunk1-functions.txt').write_text('\n'.join(listing)+'\n')
 print('PASS',len(cases),'focused native alias cases; silent charging clear and opaque escape recorded.')
if __name__=='__main__':main()
