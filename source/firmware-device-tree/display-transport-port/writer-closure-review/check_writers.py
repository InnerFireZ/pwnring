#!/usr/bin/env python3
"""Bounded whole-frame/interior references plus five ordinary setting/pad paths."""
from pathlib import Path
import hashlib,importlib.util,json,struct,subprocess
from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
from unicorn import UC_HOOK_CODE
from unicorn.arm_const import UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_R2,UC_ARM_REG_R3,UC_ARM_REG_SP
HERE=Path(__file__).resolve().parent;BASE=HERE.parents[1];ROOT=BASE.parents[1];BIAS=0x825fb0
spec=importlib.util.spec_from_file_location('writer_existing_fixture',HERE.parent/'check_native_transport.py');fixture=importlib.util.module_from_spec(spec);spec.loader.exec_module(fixture)
COMMON=[(0x83af72,0x83af84),(0x83b39c,0x83b3f6),(0x83b3f6,0x83b456)]
FUNCTIONS=[(0x83adf8,0x83ae0a,'orientation/config setter'),(0x83ae2a,0x83ae5c,'brightness lookup setter'),(0x83afc4,0x83afe6,'refresh-mode stop'),(0x83b2d4,0x83b2fa,'UART pads to software mode'),(0x83b2fa,0x83b320,'UART pads to pinmux mode')]
def sha(b):return hashlib.sha256(b).hexdigest()
def main():
 raw=fixture.ORIGINAL.read_bytes();assert sha(raw)==fixture.PIN;md=Cs(CS_ARCH_ARM,CS_MODE_THUMB);read=lambda a,n:raw[a-BIAS:a-BIAS+n]
 # Check1: entry AND interior ingress, including byte-aligned words/ADR patterns.
 common={a:dict(branches=[],words_any_byte=[],adr_candidates=[]) for a,z in COMMON}
 incoming={a:dict(branches=[],words_any_byte=[]) for a,z,_ in FUNCTIONS}
 for offset in range(0,len(raw)-3):
  address=BIAS+offset;value=struct.unpack_from('<I',raw,offset)[0]
  for a,z in COMMON:
   if a<=value&~1<z:common[a]['words_any_byte'].append((hex(address),hex(value)))
  for a,z,_ in FUNCTIONS:
   if value in(a,a|1):incoming[a]['words_any_byte'].append(hex(address))
  if offset<0x450 or offset&1:continue
  instruction=next(md.disasm(raw[offset:offset+4],address),None);h=value&65535
  target=None
  if instruction and instruction.mnemonic.startswith('b') and instruction.op_str.startswith('#'):
   try:target=int(instruction.op_str[1:],16)
   except ValueError:pass
  adr=((address+4)&~3)+(h&255)*4 if h&0xf800==0xa000 else None
  for a,z in COMMON:
   if target is not None and a<=target<z and not a<=address<z:common[a]['branches'].append((hex(address),instruction.mnemonic,hex(target)))
   if adr is not None and a<=adr<z:common[a]['adr_candidates'].append((hex(address),hex(adr)))
  for a,z,_ in FUNCTIONS:
   if target==a:incoming[a]['branches'].append(hex(address))
 assert common[0x83af72]['branches']==[('0x838a1e','bl','0x83af72'),('0x83b17e','bl','0x83af72')]
 assert common[0x83b39c]['branches']==[('0x83b44e','bl','0x83b39c')]
 assert common[0x83b3f6]['branches']==[('0x83af76','bl','0x83b3f6')]
 assert all(not r['words_any_byte'] and not r['adr_candidates'] for r in common.values())
 assert incoming[0x83b2d4]['words_any_byte']==['0x845e70'] and not incoming[0x83b2d4]['branches']
 assert incoming[0x83b2fa]['words_any_byte']==['0x845e74'] and not incoming[0x83b2fa]['branches']
 functions=[];listing=[]
 for a,z,role in FUNCTIONS:
  code=read(a,z-a);instructions=list(md.disasm(code,a));assert sum(i.size for i in instructions)==z-a
  functions.append(dict(start=hex(a),end_exclusive=hex(z),bytes=z-a,role=role,sha256=sha(code),incoming=incoming[a],calls=[dict(address=hex(i.address),target=i.op_str) for i in instructions if i.mnemonic=='bl']))
  listing.extend(f'{i.address:08x} {i.bytes.hex():8} {i.mnemonic:7} {i.op_str}' for i in instructions)
 assert list(struct.unpack('<3I',read(0x845e6c,12)))==[0x83b32b,0x83b2d5,0x83b2fb]
 assert read(0x83b1e4,16).hex()=='00010306090c0000001515120f0c0000'
 ram,boot,_=fixture.stock.initialize(raw)
 def setup(boundaries):
  cpu=fixture.stock.setup(raw,ram,boot);guard=fixture.seed(cpu)
  def hook(c,a,size,user):
   if a==0x1000:c.emu_stop()
   elif a in boundaries:boundaries[a](c)
   elif any(lo<=a<hi for lo,hi in COMMON):raise AssertionError('Unexpected whole-frame TX '+hex(a))
   elif a<0x40000:raise AssertionError('Unexpected low-address helper '+hex(a))
  cpu.hook_add(UC_HOOK_CODE,hook);return cpu,guard
 settings=[]
 # Check2: setters change logical RAM without sending a packet or touching UART.
 for value in (0,1,255):
  notifications=[]
  def notify(c):notifications.append(c.reg_read(UC_ARM_REG_R0));fixture.returned(c)
  cpu,guard=setup({0x82c7c2:notify});before=bytes(cpu.mem_read(0x20dbbc,32))
  fixture.stock.call(cpu,0x83adf8,value);fixture.preserved(cpu,guard)
  after=bytes(cpu.mem_read(0x20dbbc,32));expected=bytearray(before);expected[9]=value;expected[12:16]=struct.pack('<I',0x845e61)
  assert after==expected and notifications==[17]
  settings.append(dict(kind='orientation',input=value,notification=17,logical_ram_only=True,passed=True))
 for value in (0,1,2,5,255):
  cpu,guard=setup({});before=bytes(cpu.mem_read(0x20dbbc,32));fixture.stock.call(cpu,0x83ae2a,value);fixture.preserved(cpu,guard)
  level=max(1,min(value,5));expected=bytearray(before);expected[6]=level;expected[7]=read(0x83b1e4+level,1)[0];expected[8]=read(0x83b1ec+level,1)[0]
  # The pushed caller registers are reused as lookup workspace, then popped;
  # R0 is caller-clobbered data, not an input echo or display success status.
  assert bytes(cpu.mem_read(0x20dbbc,32))==expected
  settings.append(dict(kind='brightness',input=value,level=level,on=expected[7],off=expected[8],uninterpreted_return_register=hex(cpu.reg_read(UC_ARM_REG_R0)),logical_ram_only=True,passed=True))
 # Check3: stopping refresh and changing UART pad mode are not packet writers.
 stop_cases=[]
 for mode in (0,3):
  seen=[]
  def measure_stop(c):seen.append(['deferred_mode_stop',c.reg_read(UC_ARM_REG_R0),c.reg_read(UC_ARM_REG_R1)]);fixture.returned(c)
  def timer_stop(c):assert c.reg_read(UC_ARM_REG_R0)==0x20dbbc;seen.append(['timer_stop','0x20dbbc']);fixture.returned(c)
  cpu,guard=setup({0x83af84:measure_stop,0x829cbc:timer_stop});cpu.mem_write(0x20dbb5,bytes([1,mode]));before=bytes(cpu.mem_read(0x20dbb0,20))
  fixture.stock.call(cpu,0x83afc4);fixture.preserved(cpu,guard);expected=bytearray(before);expected[5:7]=b'\0\0';assert bytes(cpu.mem_read(0x20dbb0,20))==expected
  assert seen==([['deferred_mode_stop',0,mode]] if mode else [])+[['timer_stop','0x20dbbc']]
  stop_cases.append(dict(prior_mode=mode,calls=seen,packet_sent=False,passed=True))
 pad_cases=[]
 for entry,mode,pull in [(0x83b2d4,0,0),(0x83b2fa,1,2)]:
  seen=[]
  def pad(c):
   args=[c.reg_read(r) for r in fixture.REGS];args+=list(struct.unpack('<II',bytes(c.mem_read(c.reg_read(UC_ARM_REG_SP),8))));seen.append(args);fixture.returned(c)
  cpu,guard=setup({0x838e60:pad});fixture.stock.call(cpu,entry);fixture.preserved(cpu,guard)
  assert seen==[[8,mode,1,pull,0,0],[33,mode,1,0,0,0]]
  pad_cases.append(dict(entry=hex(entry),pad_config_arguments=seen,callbacks_only_modeled=True,packet_sent=False,passed=True))
 sdk=Path('/tmp/orbit-r11c-sdk-reference/vendor/realtek/BEE3_SDK_V1.4.1/sdk')
 compile_command=['/usr/bin/clang','--target=arm-none-eabi','-mcpu=cortex-m0plus','-mthumb','-std=c11','-fsyntax-only','-Werror','-I'+str(sdk/'inc/platform'),'-I'+str(sdk/'inc/peripheral'),str(HERE/'pad_contract.c')]
 subprocess.run(compile_command,check=True,capture_output=True,text=True)
 inputs=[Path(__file__),HERE/'pad_contract.c',HERE.parent/'check_native_transport.py',BASE/'runtime-port/display-pump-review/receipt.json',HERE.parent/'uart0-ownership-review/init-checks.json',sdk/'inc/peripheral/rtl876x_pinmux.h']
 receipt=dict(stock_sha256=fixture.PIN,common_entry_and_interior_references={hex(a):r for a,r in common.items()},new_functions=functions,settings_cases=settings,refresh_stop_cases=stop_cases,pad_cases=pad_cases,
   common_observed_wire_point='83b39c receivesUART0 base40012000,complete18-byte packet and count18 from83b44e',
   other_raw_writer='Existing83a2fe generic UART_SendData remains separate and has no observed app entry references in prior inventory',
   pad_callback_ingress='845e6c table prefix hands off83b32b/init,83b2d5/software-pad,83b2fb/pinmux-pad through existing83b320->8307b4; dispatcher body/context deferred',
   reference_scope='Fixed address words at every byte of supplied package; branch/ADR encodings at payload halfwords only; computed/indirect references not globally disproved',
   all_native_or_indirect_writers_proved=False,sole_uart_or_pad_owner_proved=False,physical_completion_proved=False,
   vendor_pad_contract_compile=compile_command,source_hashes={str(p):sha(p.read_bytes()) for p in inputs},driver_added=False,canonical_changes=False,device_calls=0,flash_ready=False)
 (HERE/'writer-checks.json').write_text(json.dumps(receipt,indent=2)+'\n');(HERE/'five-functions.txt').write_text('\n'.join(listing)+'\n')
 print('PASS common entry/interior inventory;5 new functions;8 logical-setting+2refresh-stop+2pad-call cases. No peripheral or external helper implementation runs.')
if __name__=='__main__':main()
