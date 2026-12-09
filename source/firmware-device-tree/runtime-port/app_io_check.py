"""Compiled APP wake/consumer adapter through the pinned native queue helper."""
import hashlib,io,struct,sys
from elftools.elf.elffile import ELFFile
from unicorn import UC_HOOK_CODE
from unicorn.arm_const import UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_R2,UC_ARM_REG_R3,UC_ARM_REG_SP,UC_ARM_REG_LR,UC_ARM_REG_PC,UC_ARM_REG_PRIMASK,UC_ARM_REG_IPSR,UC_ARM_REG_R4,UC_ARM_REG_R5,UC_ARM_REG_R6,UC_ARM_REG_R7,UC_ARM_REG_R8,UC_ARM_REG_R9,UC_ARM_REG_R10,UC_ARM_REG_R11

PIN='2d0f480efde36a17bdd1896020fff2a4f2b3105da72077b1d0b9664a29aaf1c2'
WAKE=(0x41574e50,0x4b415745)
REGS=[UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_R2,UC_ARM_REG_R3]
SAVED=[UC_ARM_REG_R4,UC_ARM_REG_R5,UC_ARM_REG_R6,UC_ARM_REG_R7,UC_ARM_REG_R8,UC_ARM_REG_R9,UC_ARM_REG_R10,UC_ARM_REG_R11]

def check_app_io(run,linker,objects,temp,root,definitions=(),final=False):
 sys.path.insert(0,str(root/'analysis/r11c-1304-stock/platform-port'))
 import check_stock_ports as stock
 raw=stock.ORIGINAL.read_bytes();assert hashlib.sha256(raw).hexdigest()==PIN;stock.validate(raw);ram,boot,_=stock.initialize(raw)
 assert raw[0x826878-0x825fb0:0x82687c-0x825fb0]==bytes.fromhex('06f0adfb')
 extra=[] if final else ['--defsym=qring_runtime_dispatch_queued=0x5001','--defsym=sec_port_pair_reply=0x5011']
 image=temp/'app-io-test.elf';run([linker,'-Ttext=0x850000','--entry=runtime_queue_wakeup_request',*definitions,*extra,*objects,'-o',image])
 elf=ELFFile(io.BytesIO(image.read_bytes()));symbols={s.name:int(s['st_value']) for s in elf.get_section_by_name('.symtab').iter_symbols()}
 code=[(int(s['sh_addr']),s.data()) for s in elf.iter_sections() if int(s['sh_flags'])&2 and s['sh_type']!='SHT_NOBITS' and int(s['sh_size'])]
 io_slot=struct.unpack_from('<I',raw,0x8268f0-0x825fb0)[0];assert 0x207c00<=io_slot<0x20e030
 def setup(mask=0,exception=0):
  cpu=stock.setup(raw,ram,boot);cpu.mem_map(0x850000,0x30000)
  for address,data in code:cpu.mem_write(address,data)
  cpu.mem_write(io_slot-4,struct.pack('<II',0x11110001,0x22220001));cpu.reg_write(UC_ARM_REG_PRIMASK,mask);cpu.reg_write(UC_ARM_REG_IPSR,exception)
  assert cpu.reg_read(UC_ARM_REG_IPSR)==exception
  for i,reg in enumerate(SAVED):cpu.reg_write(reg,0xa5000000+i)
  return cpu
 def returned(cpu,value=0):cpu.reg_write(UC_ARM_REG_R0,value);cpu.reg_write(UC_ARM_REG_PC,cpu.reg_read(UC_ARM_REG_LR))
 def call(cpu,name,*args):
  cpu.mem_write(0x202d00,b'\x5a'*32);stock.call(cpu,symbols[name],*args)
  assert cpu.reg_read(UC_ARM_REG_SP)==0x203000 and [cpu.reg_read(r) for r in SAVED]==[0xa5000000+i for i in range(8)]
  assert bytes(cpu.mem_read(0x202d00,32))==b'\x5a'*32
  return cpu.reg_read(UC_ARM_REG_R0)
 results=[]
 for mask,exception,io_ok,event_ok in [(0,0,1,1),(0,0,0,1),(0,0,1,0),(1,0,1,1),(0,15,1,1)]:
  cpu=setup(mask,exception);seen=[];payloads=[]
  def hook(c,address,size,user):
   if address==0x12ed6:
    queue,pointer,timeout,source=[c.reg_read(r) for r in REGS];line=struct.unpack('<I',bytes(c.mem_read(c.reg_read(UC_ARM_REG_SP),4)))[0]
    assert not timeout
    if queue==0x22220001:
     assert not seen and line==0x48;seen.append('io');payloads.append(bytes(c.mem_read(pointer,8)))
     assert payloads[-1]==struct.pack('<II',*WAKE);returned(c,io_ok)
    else:
     assert queue==0x11110001 and seen==['io'] and line==0x4d
     assert bytes(c.mem_read(pointer,1))==b'\x02';seen.append('event');returned(c,event_ok)
   elif address==0x5aa8:returned(c)
   elif address<0x40000 and address!=0x1000:raise AssertionError(hex(address))
  cpu.hook_add(UC_HOOK_CODE,hook);result=call(cpu,'runtime_queue_wakeup_request')
  eligible=not mask and not exception
  assert result==int(eligible and io_ok and event_ok)
  assert seen==([] if not eligible else ['io']+(['event'] if io_ok else []))
  assert cpu.reg_read(UC_ARM_REG_PRIMASK)==mask and cpu.reg_read(UC_ARM_REG_IPSR)==exception
  results.append({'case':'wake','primask':mask,'ipsr':exception,'io_accepted':io_ok,'event_accepted':event_ok,'calls':seen,'passed':True})
 messages=[(1,0),(14,0),(17,0),(25,0),(2<<16,0x00000203),(5<<16,0x00000103)]+[(e<<16,3) for e in range(6,11)]+[WAKE]
 for first,second in messages:
  cpu=setup();calls=[]
  def hook(c,address,size,user):
   if address==0x82cfd6:calls.append(['stock',c.reg_read(UC_ARM_REG_R0),c.reg_read(UC_ARM_REG_R1)]);returned(c)
   elif address==(symbols['qring_runtime_dispatch_queued']&~1):calls.append(['drain']);returned(c)
   elif address==(symbols['sec_port_pair_reply']&~1):calls.append(['reject',*[c.reg_read(r) for r in REGS[:3]]]);returned(c)
   elif address<0x40000 and address!=0x1000:raise AssertionError(hex(address))
  cpu.hook_add(UC_HOOK_CODE,hook);call(cpu,'pwn_stock17_app_io',first,second)
  event=first>>16
  expected=[['drain']] if (first,second)==WAKE else [['reject',second&255,event,0]] if not first&0xffff and 6<=event<=10 else [['stock',first,second]]
  assert calls==expected,(first,second,calls)
  results.append({'case':'consumer','words':[first,second],'calls':calls,'passed':True})
 if final:
  for fault in [0,1]:
   cpu=setup();queue=symbols['runtime_event_queue_storage'];cpu.mem_write(queue,bytes(600))
   cpu.mem_write(queue+576,struct.pack('<IIIIII',0,0 if fault else 1,0,fault,fault,0))
   call(cpu,'pwn_stock17_app_io',*WAKE)
   assert bytes(cpu.mem_read(queue+576,24))==struct.pack('<IIIIII',0 if fault else 1,0,0,0,0,0)
   results.append({'case':'actual_private_queue_fault_drain' if fault else 'actual_private_queue_tick_drain','passed':True})
 assert hashlib.sha256(stock.ORIGINAL.read_bytes()).hexdigest()==PIN
 return {'original_sha256':PIN,'cases':results,'source_port':'runtime_queue_wakeup_request',
         'required_app_call_site':'826878','original_app_target':'82cfd6','replacement':'pwn_stock17_app_io',
         'native_queue_helper':'826898','unsupported_exception_or_masked_context_refused':True,
         'legacy_unqualified_security_always_rejected':True,'actual_private_drain_executed':final,
         'substitutions':['OS queue-copy/result','log','stock APP passthrough action','policy rejection call in consumer glue cases'],
         'source_epoch_or_actual_scheduler_delivery_proven':False,'hardware_activated':False,'flash_ready':False}
