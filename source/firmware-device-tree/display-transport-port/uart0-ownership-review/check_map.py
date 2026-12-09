#!/usr/bin/env python3
"""Bounded ordinary UART0 application map; no ROM, device or production edits."""
from pathlib import Path
import hashlib,importlib.util,json,struct
from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
from unicorn import UC_HOOK_CODE,UC_HOOK_MEM_WRITE
from unicorn.arm_const import UC_ARM_REG_R0,UC_ARM_REG_PC
HERE=Path(__file__).resolve().parent;BASE=HERE.parents[1];ROOT=BASE.parents[1]
SOURCE=ROOT/'firmware/original/R11C_1304/RT11C_1.00.17_251215.bin';BIAS=0x825fb0
PIN='2d0f480efde36a17bdd1896020fff2a4f2b3105da72077b1d0b9664a29aaf1c2'
spec=importlib.util.spec_from_file_location('uart_component',HERE.parent/'check_native_transport.py');fixture=importlib.util.module_from_spec(spec);spec.loader.exec_module(fixture)
FUNCTIONS=[(0x839660,0x8396b8,'UART clock selector'),(0x83a17c,0x83a19e,'UART deinitializer'),
           (0x83b32a,0x83b39c,'display UART initializer'),(0x846d78,0x846dce,'UART0 DLPS register save'),
           (0x846dce,0x846e3e,'UART0 DLPS register restore')]
def sha(b):return hashlib.sha256(b).hexdigest()
def main():
 raw=SOURCE.read_bytes();assert sha(raw)==PIN;read=lambda a,n:raw[a-BIAS:a-BIAS+n];md=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
 # Check1: exact peripheral literal consumers and five complete local bodies.
 literals=[BIAS+o for o in range(0x450,len(raw)-3,2) if struct.unpack_from('<I',raw,o)[0]==0x40012000]
 assert literals==[0x8396e0,0x83a3b4,0x83b468,0x846e58]
 consumers=[];refs={a:dict(words=[],direct_branches=[]) for a,_,_ in FUNCTIONS}
 for o in range(0x450,len(raw)-3,2):
  a=BIAS+o;word=struct.unpack_from('<I',raw,o)[0];i=next(md.disasm(raw[o:o+4],a),None)
  if i and i.mnemonic=='ldr' and '[pc, #' in i.op_str:
   literal=((a+4)&~3)+int(i.op_str.split('#')[1].split(']')[0],0)
   if literal in literals:consumers.append((a,literal))
  for entry in refs:
   if word in (entry,entry|1):refs[entry]['words'].append(a)
   if i and i.mnemonic in ('bl','b') and i.op_str==f'#{hex(entry)}':refs[entry]['direct_branches'].append(a)
 assert consumers==[(0x839662,0x8396e0),(0x83a17c,0x83a3b4),(0x83b384,0x83b468),(0x83b44c,0x83b468),(0x846d8a,0x846e58),(0x846db8,0x846e58),(0x846de2,0x846e58),(0x846e2a,0x846e58)]
 functions=[];listing=[]
 for a,z,role in FUNCTIONS:
  instructions=list(md.disasm(read(a,z-a),a));assert sum(i.size for i in instructions)==z-a
  functions.append(dict(start=hex(a),end_exclusive=hex(z),role=role,bytes=z-a,sha256=sha(read(a,z-a)),calls=[dict(address=hex(i.address),target=i.op_str) for i in instructions if i.mnemonic in ('bl','blx')],references={k:[hex(x) for x in v] for k,v in refs[a].items()}))
  listing.extend(f'{i.address:08x} {i.bytes.hex():8} {i.mnemonic:7} {i.op_str}' for i in instructions)
 assert read(0x846afa,2)==bytes.fromhex('7047')
 # Check2: application vector/default ownership, reusing existing actual installer witness.
 default=struct.unpack('<I',read(0x8471bc,4))[0];assert default==0x838b4d
 slots={n:struct.unpack('<I',read(0x8464c8+4*n,4))[0] for n in (27,28)};assert set(slots.values())=={default}
 vector_path=BASE/'button-input-port/irq-vector-checks.json';vector=json.loads(vector_path.read_text())
 assert vector['stock_sha256']==PIN and all(c['all_58_vector_slots_checked'] for c in vector['cases'])
 assert sha((BASE/'button-input-port/check_irq_vector.py').read_bytes())==vector['checker_sha256']
 # Check3: actual DLPS save/restore only touch config/register snapshots, not TX FIFO.
 ram,boot,_=fixture.stock.initialize(raw);cases=[]
 for entry in (0x846d78,0x846dce):
  cpu=fixture.stock.setup(raw,ram,boot);cpu.mem_map(0x40000000,0x13000)
  cpu.mem_write(0x40012000,bytes(range(128)));cpu.mem_write(0x20d9fc,bytes(range(48)))
  guard=fixture.seed(cpu);writes=[];before=bytes(cpu.mem_read(0x40012024,4))
  def write(c,access,a,size,value,user):writes.append((a,size,value))
  def code(c,a,size,user):
   if a==0x1000:c.emu_stop()
   elif a<0x40000:raise AssertionError('Unexpected helper '+hex(a))
  cpu.hook_add(UC_HOOK_MEM_WRITE,write,begin=0x40000000,end=0x40012fff);cpu.hook_add(UC_HOOK_CODE,code)
  fixture.stock.call(cpu,entry);fixture.preserved(cpu,guard)
  assert not any(a<=0x40012024<a+n for a,n,_ in writes)
  assert bytes(cpu.mem_read(0x40012024,4))==before
  cases.append(dict(entry=hex(entry),writes=[dict(address=hex(a),bytes=n,value=hex(v)) for a,n,v in writes],tx_fifo_written=False,passed=True))
 sdk=Path('/tmp/orbit-r11c-sdk-reference/vendor/realtek/BEE3_SDK_V1.4.1/sdk')
 inputs=[Path(__file__),HERE.parent/'check_native_transport.py',vector_path,BASE/'button-input-port/check_irq_vector.py',sdk/'inc/platform/rtl876x.h',sdk/'inc/peripheral/rtl876x_uart.h',sdk/'src/mcu/peripheral/rtl876x_io_dlps.c']
 receipt=dict(stock_sha256=PIN,functions=functions,uart0_literal_words=[hex(a) for a in literals],literal_consumers=[[hex(a),hex(p)] for a,p in consumers],uart_vector_slots={str(n):hex(v) for n,v in slots.items()},vector_installer_witness_reused=True,preexisting_nondefault_vector_preserved=True,dlps_cases=cases,
   source_hashes={str(p):sha(p.read_bytes()) for p in inputs},next_application_targets=['83a19e UART_Init','83a264 UART_StructInit','83a2a2 UART_INTConfig'],
   all_writer_ownership_proved=False,tx_interrupt_owner_proved=False,existing_whole_frame_queue_found=False,
   static_limit='Exact-base literal/PC-load/direct-reference inventory only; computed peripheral aliases, indirect callers and opaque external IRQ owners are not disproved.',
   substitutions=['Flat peripheral register model for DLPS save/restore; no real DLAB banking or IRQ delivery'],device_calls=0,production_changes=False,flash_ready=False)
 (HERE/'map.json').write_text(json.dumps(receipt,indent=2)+'\n');(HERE/'five-functions.txt').write_text('\n'.join(listing)+'\n')
 print('PASS 5 pinned UART functions;4 literal words/8 loads;vector witness;2 native DLPS no-FIFO cases. IRQ/whole-frame owner remains unqualified.')
if __name__=='__main__':main()
