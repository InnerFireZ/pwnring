"""Actual stock initialization + final private runtime, with explicit modeled ports."""
import hashlib,importlib.util,io,struct
from elftools.elf.elffile import ELFFile
from unicorn.arm_const import UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_R2,UC_ARM_REG_R3,UC_ARM_REG_SP,UC_ARM_REG_LR,UC_ARM_REG_PC,UC_ARM_REG_PRIMASK

def check_retired_keyboard_boot(run,linker,production,temp,root,final_elf=None):
 from retired_keyboard_boot_check import check_retired_keyboard_boot as check
 return check(run,linker,production,temp,root,final_elf)

def check_integrated_boot(run,linker,production,temp,root,missing):
 path=root/'analysis/r11c-1304-stock/ram-init-port/check_ram_init.py'
 spec=importlib.util.spec_from_file_location('private_boot_source_fixture',path);ram_module=importlib.util.module_from_spec(spec);spec.loader.exec_module(ram_module)
 raw=ram_module.ORIGINAL.read_bytes();ram_module.validate(raw)
 assert 'runtime_private_store_port' not in missing,'Use the actual selected private provider'
 overrides={'runtime_frequency':0x3011,'runtime_ticks':0x3021,'runtime_server_register':0x3031}
 definitions=[f'--defsym={name}={overrides.get(name,0x3101)}' for name in missing]
 image=temp/'integrated-private-boot-test.elf';script=temp/'private-boot-fixture.ld'
 script.write_text('SECTIONS { .text 0x850000 : { *(.text*) } .rodata : { *(.rodata*) } .bss.pwn_event_queue 0x20e87c (NOLOAD) : { *(.bss.pwn_event_queue) } .ARM.attributes 0 : { *(.ARM.attributes) } }\n')
 run([linker,'-T',script,'--entry=pwn_private_initialize',*definitions,production,'-o',image])
 elf=ELFFile(io.BytesIO(image.read_bytes()));symbols={s.name:int(s['st_value']) for s in elf.get_section_by_name('.symtab').iter_symbols()}
 assert 'pwn_stock17_ram_initialize' in symbols
 assert symbols['runtime_event_queue_storage']==0x20e87c
 code=[(int(s['sh_addr']),s.data()) for s in elf.iter_sections() if int(s['sh_flags'])&2 and s['sh_type']!='SHT_NOBITS' and int(s['sh_size'])]
 class Integrated(ram_module.Fixture):
  def __init__(self,fill):
   self.custom_registrations=0;self.setter_calls=[]
   super().__init__(raw,True,fill);self.cpu.mem_map(0x850000,0x30000)
   for address,data in code:self.cpu.mem_write(address,data)
  def code(self,cpu,address,size,ignored):
   args=[cpu.reg_read(r) for r in [UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_R2,UC_ARM_REG_R3]]
   if address in (0x3010,0x3020,0x3030) or (address==0x83c008 and args[2]==308):
    if address==0x3010:result=32768
    elif address==0x3020:result=0
    else:
     pointer,attributes,length,callback=args;assert length==308 and callback&1
     data=self.read(attributes,308);assert [data[i*28+24] for i in [6,8,9]]==[0x80,8,0x88]
     assert 0x20e040<=pointer<0x20e87c;cpu.mem_write(pointer,b'\x07');self.custom_registrations+=1;result=1
    cpu.reg_write(UC_ARM_REG_R0,result);cpu.reg_write(UC_ARM_REG_PC,cpu.reg_read(UC_ARM_REG_LR));return
   if address==0x4926:
    selector,param,length,value=args;assert selector in (0x102,0x3600)
    assert param in (0x202,0x203,0x204,0x205,0x212,0x213,0x214) and length in (1,2)
    self.setter_calls.append((selector,param,self.read(value,length).hex()))
    status=struct.unpack('<I',self.read(cpu.reg_read(UC_ARM_REG_SP),4))[0];cpu.mem_write(status,b'\0');cpu.reg_write(UC_ARM_REG_PC,cpu.reg_read(UC_ARM_REG_LR));return
   super().code(cpu,address,size,ignored)
  def custom(self,name,*args):
   for reg,value in zip([UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_R2,UC_ARM_REG_R3],args):self.cpu.reg_write(reg,value)
   self.cpu.reg_write(UC_ARM_REG_SP,0x203000);self.cpu.reg_write(UC_ARM_REG_LR,0x1001)
   self.cpu.emu_start(symbols[name]|1,0x1000,count=50000)
   assert self.cpu.reg_read(UC_ARM_REG_PC)==0x1000 and self.cpu.reg_read(UC_ARM_REG_SP)==0x203000 and self.cpu.reg_read(UC_ARM_REG_PRIMASK)==0
   return self.cpu.reg_read(UC_ARM_REG_R0)
 results=[]
 for fill in (b'\xa5',b'\x5a\x17\x8e\xc3'):
  fixture=Integrated(fill);lower=fixture.read(0x207be0,32);heap=fixture.read(0x20ec00,256)
  assert fixture.custom('runtime_anchor_port')==0
  fixture.custom('pwn_stock17_ram_initialize');fixture.call(0x826470);fixture.call(0x8269e4,0);fixture.call(0x82dc78,0x82d065)
  zeroed=bytearray(3024);struct.pack_into('<I',zeroed,12,0x50575231)
  assert fixture.read(0x20e030,3024)==bytes(zeroed)
  assert fixture.custom('runtime_private_store_port')==0x20e030 and fixture.custom('runtime_anchor_port')==0x20e030
  assert fixture.custom('pwn_private_initialize',0x20e030)==0
  assert fixture.custom('qring_hid_register',0)==7 and fixture.custom_registrations==1
  assert fixture.custom('orbit_runtime_state')==0x20e040
  assert fixture.read(0x20e030,16)==struct.pack('<IIII',0x50574e31,0x20e040,1,0x50575231)
  assert len(fixture.setter_calls)==7 and (0x102,0x204,'03') in fixture.setter_calls and (0x102,0x203,'0100') in fixture.setter_calls
  private=fixture.read(0x20e030,3024);fixture.private_guard=True
  for index in (0,1,2,2,3,0xffffffff):fixture.call(0x8269e4,index)
  fixture.call(0x82dc78,0x82d065)
  assert fixture.read(0x20e030,3024)==private and fixture.read(0x207be0,32)==lower and fixture.read(0x20ec00,256)==heap
  assert fixture.read(0x209c10,4)==struct.pack('<I',0x82d065)
  results.append({'dirty_fill':fill.hex(),'actual_runtime_anchor_state_and_metadata_survived':True,'actual_stock_overlays_and_uart_registration_survived':True,'private_span_bytes':3024,'passed':True})
 negative=Integrated(b'\xa5');negative.cpu.mem_write(ram_module.LENGTH_WORD,struct.pack('<I',ram_module.STOCK_LENGTH))
 negative.custom('pwn_stock17_ram_initialize')
 assert negative.custom('runtime_private_store_port')==0 and negative.custom('runtime_anchor_port')==0
 assert negative.custom('qring_hid_register',0)==255 and not negative.custom_registrations
 # A wrong final queue address must disable the provider rather than expose another region.
 script.write_text(script.read_text().replace('0x20e87c','0x20e880'))
 run([linker,'-T',script,'--entry=pwn_private_initialize',*definitions,production,'-o',image])
 elf=ELFFile(io.BytesIO(image.read_bytes()));symbols={s.name:int(s['st_value']) for s in elf.get_section_by_name('.symtab').iter_symbols()}
 assert symbols['runtime_event_queue_storage']==0x20e880
 code=[(int(s['sh_addr']),s.data()) for s in elf.iter_sections() if int(s['sh_flags'])&2 and s['sh_type']!='SHT_NOBITS' and int(s['sh_size'])]
 negative=Integrated(b'\x5a');negative.custom('pwn_stock17_ram_initialize')
 assert negative.custom('runtime_private_store_port')==0 and negative.custom('runtime_anchor_port')==0
 assert negative.custom('qring_hid_register',0)==255 and not negative.custom_registrations
 assert hashlib.sha256(ram_module.ORIGINAL.read_bytes()).hexdigest()==ram_module.SHA256
 return {'cases':results,'source_package_sha256':ram_module.SHA256,'final_production_object_sha256':hashlib.sha256(production.read_bytes()).hexdigest(),
  'bss_change':'Emulator memory only: length5814->64ac at826730; no modified firmware file',
  'queue_placement':'Selected20e87c; actual compiled provider refuses any other final queue address',
  'compiled_boot_hook_and_provider_executed':True,'missing_expanded_zero_and_wrong_queue_refused':True,
  'boot_call_site':'826708 original BL826450; wrapper chains original before private init',
  'no_pre_scheduler_uptime_read':True,
  'modeled_ports':['HID registration/resource acceptance','security cached-setter status0','ROM copies/clear/log/server registration from existing fixture'],
  'actual_boot_hook_or_hardware_provider_proven':False,'actual_controller_or_charging_proven':False,'firmware_image_created':False,'flash_ready':False}
