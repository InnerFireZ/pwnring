"""Cold-boot service hook; ordinary native init/order and compiled private registration."""
import hashlib,io,struct,sys
from elftools.elf.elffile import ELFFile
from unicorn import UC_HOOK_CODE
from unicorn.arm_const import UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_R2,UC_ARM_REG_R3,UC_ARM_REG_SP,UC_ARM_REG_LR,UC_ARM_REG_PC,UC_ARM_REG_R4,UC_ARM_REG_R5,UC_ARM_REG_R6,UC_ARM_REG_R7,UC_ARM_REG_R8,UC_ARM_REG_R9,UC_ARM_REG_R10,UC_ARM_REG_R11
from stock17_name_check import bl
PIN='2d0f480efde36a17bdd1896020fff2a4f2b3105da72077b1d0b9664a29aaf1c2'
REGS=[UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_R2,UC_ARM_REG_R3]
SAVED=[UC_ARM_REG_R4,UC_ARM_REG_R5,UC_ARM_REG_R6,UC_ARM_REG_R7,UC_ARM_REG_R8,UC_ARM_REG_R9,UC_ARM_REG_R10,UC_ARM_REG_R11]
ORDINARY=[0x83bfee,0x82dc78,0x82db62,0x82da50,0x82de96,0x83a964,0x83c060,0x83c12c,0x83ad52,0x82e048]
def check_services(run,linker,objects,temp,root,definitions=(),final=False):
 sys.path.insert(0,str(root/'analysis/r11c-1304-stock/platform-port'));import check_stock_ports as stock
 raw=stock.ORIGINAL.read_bytes();assert hashlib.sha256(raw).hexdigest()==PIN;stock.validate(raw);ram,boot,_=stock.initialize(raw)
 assert raw[0x8269ac-0x825fb0:0x8269b0-0x825fb0]==bytes.fromhex('06f022ff')
 assert raw[0x82d7f4-0x825fb0:0x82d7fa-0x825fb0]==bytes.fromhex('10b505200ef0')
 assert raw[0x82d8de-0x825fb0:0x82d8e0-0x825fb0]==bytes.fromhex('10bd')
 assert raw[0x8269b0-0x825fb0:0x8269bc-0x825fb0]==bytes.fromhex('fff7c9fffff7dcffecf703dc')
 script=temp/'services-fixture.ld';script.write_text('SECTIONS { .text 0x850000 : { *(.text*) } .rodata : { *(.rodata*) } .bss.pwn_event_queue 0x20e87c (NOLOAD) : { *(.bss.pwn_event_queue) } }\n')
 defs=list(definitions)
 if not final:defs+=['--defsym=qring_hid_register=0x5001']
 image=temp/'services-test.elf';run([linker,'-T',script,'--entry=pwn_stock17_services_initialize',*defs,*objects,'-o',image])
 elf=ELFFile(io.BytesIO(image.read_bytes()));symbols={s.name:int(s['st_value']) for s in elf.get_section_by_name('.symtab').iter_symbols()}
 code=[(int(s['sh_addr']),s.data()) for s in elf.iter_sections() if int(s['sh_flags'])&2 and s['sh_type']!='SHT_NOBITS' and int(s['sh_size'])]
 def setup(private='ready',accepted=1,ordinary_failure=False,ret=0x13572468,private_result=5,caller=False):
  cpu=stock.setup(raw,ram,boot);cpu.mem_map(0x850000,0x30000)
  for address,data in code:cpu.mem_write(address,data)
  cpu.mem_write(0x2001ec,b'\0');cpu.mem_write(0x826730,struct.pack('<I',0x64ac));cpu.mem_write(0x82d7f6,bytes.fromhex('0620'))
  cpu.mem_write(0x20e030,bytes(3024));cpu.mem_write(0x20e03c,struct.pack('<I',0 if private=='unready' else 0x50575231))
  if private=='foreign':cpu.mem_write(0x20e030,struct.pack('<I',0x82d065))
  initial_private=bytes(cpu.mem_read(0x20e030,3024));seen=[];custom=[];continuations=[];setters=[];ticks=[]
  def returned(value=0):cpu.reg_write(UC_ARM_REG_R0,value);cpu.reg_write(UC_ARM_REG_PC,cpu.reg_read(UC_ARM_REG_LR))
  def hook(c,address,size,user):
   args=[c.reg_read(r) for r in REGS]
   if address in ORDINARY:
    assert address==ORDINARY[len(seen)],(hex(address),seen);seen.append(address)
    if address==ORDINARY[0]:assert args[0]==6;result=1
    elif address in ORDINARY[1:6]:assert args[0]==0x82d065;result=255 if ordinary_failure and len(seen)==3 else len(seen)-2
    elif address==0x83c060:assert args[0]==0x82d065;result=1
    elif address==0x83c12c:assert args[0]==1;result=1
    elif address==0x83ad52:assert args[1]==1;result=9
    else:result=ret
    returned(result)
   elif address==(symbols['qring_hid_register']&~1):
    assert seen==ORDINARY and args[0]==0;custom.append('private_entry')
    ids=bytes(c.mem_read(0x209be7,6));assert ids==bytes([0,255 if ordinary_failure else 1,2,3,4,9]),ids
    if not final:returned(private_result)
   elif final and address==(symbols.get('runtime_ticks',0)&~1):
    raise AssertionError('Pre-scheduler uptime call is forbidden')
   elif address==0x83c008:
    assert final and seen==ORDINARY and args[2]==308;custom.append('private_registration')
    attrs=bytes(c.mem_read(args[1],308));assert [attrs[i*28+24] for i in (6,8,9)]==[0x80,8,0x88]
    assert 0x20e040<=args[0]<0x20e87c;c.mem_write(args[0],b'\x05');returned(accepted)
   elif address==0x4926:
    assert final and args[0] in (0x102,0x3600) and args[1] in (0x202,0x203,0x204,0x205,0x212,0x213,0x214) and args[2] in (1,2)
    setters.append(args[:3]);status=struct.unpack('<I',bytes(c.mem_read(c.reg_read(UC_ARM_REG_SP),4)))[0];c.mem_write(status,b'\0');returned()
   elif address in (0x826946,0x826970,0x131c2):
    assert caller and seen==ORDINARY and custom;continuations.append(address)
    if len(continuations)==1:assert args[0]==ret
    returned(0xdeadbeef)
   elif address==0x8269bc:
    assert caller and continuations==[0x826946,0x826970,0x131c2];c.emu_stop()
   elif address<0x40000 and address!=0x1000:raise AssertionError(hex(address))
  cpu.hook_add(UC_HOOK_CODE,hook)
  def call(entry,*args):
   for r,v in zip(REGS,args):cpu.reg_write(r,v)
   for i,r in enumerate(SAVED):cpu.reg_write(r,0xa5000000+i)
   cpu.reg_write(UC_ARM_REG_SP,0x203000);cpu.reg_write(UC_ARM_REG_LR,0x1001);cpu.mem_write(0x202d00,b'\x5a'*32)
   cpu.emu_start(entry|1,0x8269bc if caller else 0x1000,count=50000)
   assert cpu.reg_read(UC_ARM_REG_PC)==(0x8269bc if caller else 0x1000)
   assert cpu.reg_read(UC_ARM_REG_SP)==0x203000 and [cpu.reg_read(r) for r in SAVED]==[0xa5000000+i for i in range(8)]
   assert bytes(cpu.mem_read(0x202d00,32))==b'\x5a'*32
   return cpu.reg_read(UC_ARM_REG_R0)
  return cpu,seen,custom,continuations,setters,ticks,initial_private,call
 cases=[]
 configs=[('ready',1,False,0x13572468,5),('ready',0,False,0xffffffff,255),('unready',1,False,0,255),('foreign',1,False,0x81234567,255),('ready',1,True,0x24681357,7)]
 for private,accepted,ordinary_failure,ret,result in configs:
  cpu,seen,custom,continuations,setters,ticks,initial,call=setup(private,accepted,ordinary_failure,ret,result)
  assert call(symbols['pwn_stock17_services_initialize'])==ret and seen==ORDINARY
  if final:
   expected=private=='ready';assert custom==['private_entry']+(['private_registration'] if expected else [])
   assert len(setters)==(7 if expected else 0) and not ticks
   if not expected:assert bytes(cpu.mem_read(0x20e030,3024))==initial
   else:
    state=bytes(cpu.mem_read(0x20e030,3024));before=len(custom);before_ticks=len(ticks)
    assert call(symbols['qring_hid_register'],0)==(5 if accepted else 255)
    assert len(custom)==before+1 and len(ticks)==before_ticks and bytes(cpu.mem_read(0x20e030,3024))==state
  else:assert custom==['private_entry']
  cases.append({'private_state':private,'custom_registration_accepted':bool(accepted),'stock_service_failure':ordinary_failure,'preserved_native_r0':hex(ret),'actual_native_order':[hex(a) for a in seen],'repeated_private_registration_does_not_mutate_or_retry':final and private=='ready','passed':True})
 cpu,seen,custom,continuations,setters,ticks,initial,call=setup(caller=True)
 cpu.mem_write(0x8269ac,bl(0x8269ac,symbols['pwn_stock17_services_initialize']));call(0x8269ac)
 assert continuations==[0x826946,0x826970,0x131c2]
 cases.append({'case':'actual_patched_caller_then_original_continuations_scheduler','passed':True})
 assert hashlib.sha256(stock.ORIGINAL.read_bytes()).hexdigest()==PIN
 return {'original_stock17_sha256':PIN,'cases':cases,'required_hook':{'call_site':'0x8269ac','original_bytes':'06f022ff','original_target':'0x82d7f4','replacement':'pwn_stock17_services_initialize'},'required_capacity_patch':{'address':'0x82d7f6','original_bytes':'0520','replacement_bytes':'0620'},'original_init_executed_first':True,'original_init_native_ids_and_general_callback_preserved':True,'return_callee_saved_sp_and_redzones_preserved':True,'actual_final_private_registration_executed':final,'no_pre_scheduler_clock_read':True,'phase':'Cold boot once, after original services and before826946/826970/scheduler131c2','substitutions':['Existing native service registration/helper bodies and their result/IDs','FINAL-only local cached security setter status0 and custom GATT resource acceptance; no async activation','Standalone-only private registration return'],'repeat_whole_native_initialization_supported':False,'controller_completion_or_clock_contract_qualified':False,'hardware_tested':False,'flash_ready':False}
