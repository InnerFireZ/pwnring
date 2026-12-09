#!/usr/bin/env python3
"""Next application-only chunk: UART defaults/init/IRQ config/direct FIFO writer."""
from pathlib import Path
import hashlib,importlib.util,json,struct,subprocess
from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
from unicorn import UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE
from unicorn.arm_const import UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_R2
HERE=Path(__file__).resolve().parent
spec=importlib.util.spec_from_file_location('uart_previous_chunk',HERE/'check_map.py');old=importlib.util.module_from_spec(spec);spec.loader.exec_module(old)
fixture=old.fixture;U=0x40012000
FUNCTIONS=[(0x83a19e,0x83a264,'UART_Init'),(0x83a264,0x83a292,'UART_StructInit'),(0x83a2a2,0x83a2fe,'UART_INTConfig'),(0x83a2fe,0x83a312,'UART_SendData')]
def sha(b):return hashlib.sha256(b).hexdigest()
def main():
 raw=old.SOURCE.read_bytes();assert sha(raw)==old.PIN;md=Cs(CS_ARCH_ARM,CS_MODE_THUMB);sdk=Path('/tmp/orbit-r11c-sdk-reference/vendor/realtek/BEE3_SDK_V1.4.1/sdk')
 command=['/usr/bin/clang','--target=arm-none-eabi','-mcpu=cortex-m0plus','-mthumb','-std=c11','-fsyntax-only','-Werror','-I'+str(sdk/'inc/platform'),'-I'+str(sdk/'inc/peripheral'),str(HERE/'init_layout.c')]
 subprocess.run(command,check=True,capture_output=True,text=True)
 functions=[];listing=[];references={a:dict(words=[],direct_branches=[]) for a,_,_ in FUNCTIONS}
 for offset in range(0x450,len(raw)-3,2):
  address=old.BIAS+offset;word=struct.unpack_from('<I',raw,offset)[0];instruction=next(md.disasm(raw[offset:offset+4],address),None)
  for entry in references:
   if word in (entry,entry|1):references[entry]['words'].append(hex(address))
   if instruction and instruction.mnemonic in ('b','bl') and instruction.op_str==f'#{hex(entry)}':references[entry]['direct_branches'].append(hex(address))
 for a,z,role in FUNCTIONS:
  code=raw[a-old.BIAS:z-old.BIAS];instructions=list(md.disasm(code,a));assert sum(i.size for i in instructions)==z-a
  functions.append(dict(start=hex(a),end_exclusive=hex(z),role=role,sha256=sha(code),bytes=len(code),observed_references=references[a]))
  listing.extend(f'{i.address:08x} {i.bytes.hex():8} {i.mnemonic:7} {i.op_str}' for i in instructions)
 ram,boot,_=fixture.stock.initialize(raw)
 def setup(miscr):
  cpu=fixture.stock.setup(raw,ram,boot);cpu.mem_map(0x40000000,0x13000);cpu.mem_write(U,bytes(128));cpu.mem_write(U+0x28,struct.pack('<I',miscr))
  state=dict(lcr=0x80,ier=0xffff,dlh=0x55,writes=[],reads=[],calls=[],config=None);cpu.mem_write(U+0xc,struct.pack('<I',state['lcr']))
  def read(c,access,a,size,value,user):
   state['reads'].append(a)
   if a==U+4:c.mem_write(a,struct.pack('<I',state['dlh'] if state['lcr']&0x80 else state['ier']))
  def write(c,access,a,size,value,user):
   state['writes'].append((a,value))
   if a==U+0xc:state['lcr']=value
   elif a==U+4:state['dlh' if state['lcr']&0x80 else 'ier']=value
  def code(c,a,size,user):
   if a==0x1000:c.emu_stop()
   elif a in (0x838e60,0x838e42,0x8393d8):
    state['calls'].append(hex(a));fixture.returned(c)
   elif a==0x83a19e:
    p=c.reg_read(UC_ARM_REG_R1);state['config']=bytes(c.mem_read(p,28)).hex()
   elif a<0x40000:raise AssertionError('Unexpected helper '+hex(a))
  cpu.hook_add(UC_HOOK_MEM_READ,read,begin=U,end=U+127);cpu.hook_add(UC_HOOK_MEM_WRITE,write,begin=U,end=U+127);cpu.hook_add(UC_HOOK_CODE,code)
  return cpu,state
 results=[]
 # Actual outer initializer and all three nested UART helpers execute unchanged.
 for miscr in (0,0xffffffff):
  cpu,state=setup(miscr);guard=fixture.seed(cpu);fixture.stock.call(cpu,0x83b32a);fixture.preserved(cpu,guard)
  config=bytes.fromhex(state['config']);fields=struct.unpack('<13H2B',config)
  assert fields[10:13]==(8,0,0) and state['ier']==0 and not state['lcr']&0x80
  assert struct.unpack('<I',bytes(cpu.mem_read(U+0x28,4)))[0]==miscr
  assert not any(a==U+0x24 for a,_ in state['writes'])
  assert struct.unpack('<I',bytes(cpu.mem_read(U+8,4)))[0]&8
  results.append(dict(case='native_outer_init',initial_miscr=hex(miscr),final_miscr=hex(miscr),interrupt_enable=state['ier'],dma_global=fields[10],tx_dma_request=fields[11],rx_dma_request=fields[12],config=state['config'],fifo_written=False,helper_boundaries=state['calls'],passed=True))
 # The helper can toggle a hardware TX-empty interrupt; it installs no ISR/queue.
 for enable in (0,1):
  cpu,state=setup(0);state['lcr']=0;state['ier']=5;cpu.mem_write(U+0xc,bytes(4));guard=fixture.seed(cpu)
  fixture.stock.call(cpu,0x83a2a2,U,2,enable);fixture.preserved(cpu,guard)
  assert state['ier']==(7 if enable else 5)
  assert state['writes']==[(U+4,state['ier'])]
  results.append(dict(case='tx_empty_interrupt_toggle',enable=enable,final_ier=state['ier'],only_enable_register_written=True,handler_or_queue_installed=False,passed=True))
 # Adjacent ordinary writer is synchronous unchecked FIFO writes, not a queue.
 cpu,state=setup(0);packet=bytes(range(18));cpu.mem_write(0x202000,packet);guard=fixture.seed(cpu)
 fixture.stock.call(cpu,0x83a2fe,U,0x202000,18);fixture.preserved(cpu,guard)
 assert state['reads']==[] and state['writes']==[(U+0x24,b) for b in packet]
 results.append(dict(case='generic_direct_writer',bytes=18,status_reads=0,queued_or_completion_checked=False,passed=True))
 paths=[Path(__file__),HERE/'init_layout.c',HERE/'check_map.py',sdk/'src/mcu/peripheral/rtl876x_uart.c',sdk/'inc/peripheral/rtl876x_uart.h']
 receipt=dict(stock_sha256=old.PIN,functions=functions,vendor_layout_compile=command,cases=results,source_hashes={str(p):sha(p.read_bytes()) for p in paths},
  conclusion='Configured initializer disables UART interrupts; global DMA mode8 with TX/RX requests0 preserves prior MISCR. No existing TX queue/handler installed by reviewed code.',
  substitutions=['Banked DLH/IER model using actual LCR.DLAB; remaining registers flat','Pad/pinmux/peripheral-clock calls return without following their bodies'],
  not_proved=['Inherited IRQ owner and actual hardware delivery','All indirect/computed UART writers','Prior MISCR/clock/reset state or reserved DMA channel','Controller inter-byte gap tolerance/abort/resync'],
  driver_implemented=False,device_calls=0,production_changes=False,flash_ready=False)
 (HERE/'init-checks.json').write_text(json.dumps(receipt,indent=2)+'\n');(HERE/'four-init-functions.txt').write_text('\n'.join(listing)+'\n')
 print('PASS real vendor struct compile;4 application bodies;2 banked initializer cases+2TX interrupt toggles+1direct FIFO writer. No qualified inherited IRQ/queue owner.')
if __name__=='__main__':main()
