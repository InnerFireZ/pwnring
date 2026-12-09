"""Actual cold runtime/keyboard installation after ordinary legacy-HID retirement."""
import hashlib,importlib.util,io,json,struct
from pathlib import Path
from elftools.elf.elffile import ELFFile
from unicorn.arm_const import *

def check_retired_keyboard_boot(run,linker,production,temp,root,final_elf=None):
 source=root/'analysis/r11c-1304-stock/legacy-hid-retirement/check_cold_init.py'
 spec=importlib.util.spec_from_file_location('retired_runtime_cold_fixture',source);cold=importlib.util.module_from_spec(spec);spec.loader.exec_module(cold)
 raw=cold.ram.ORIGINAL.read_bytes();cold.validate(raw);pages,evidence=cold.registration.captured_pages()
 if final_elf is None:
  script=temp/'retired-keyboard.ld';script.write_text('SECTIONS { .text 0x850000 : { *(.text*) } .rodata : { *(.rodata*) } .bss.pwn_event_queue 0x20e87c (NOLOAD) : { *(.bss.pwn_event_queue) } }')
  image=temp/'retired-keyboard.elf';run([linker,'-T',script,'--entry=pwn_stock17_services_initialize',production,'-o',image])
 else:image=Path(final_elf)
 elf=ELFFile(io.BytesIO(image.read_bytes()));assert elf['e_type']=='ET_EXEC'
 symbols={s.name:int(s['st_value']) for s in elf.get_section_by_name('.symtab').iter_symbols() if s.name}
 assert not [s.name for s in elf.get_section_by_name('.symtab').iter_symbols() if s.name and s['st_shndx']=='SHN_UNDEF']
 assert symbols['runtime_event_queue_storage']==0x20e87c
 compiled=[(int(s['sh_addr']),s.data()) for s in elf.iter_sections() if int(s['sh_flags'])&2 and s['sh_type']!='SHT_NOBITS' and int(s['sh_size'])]
 executable=[(int(s['sh_addr']),int(s['sh_size'])) for s in elf.iter_sections() if int(s['sh_flags'])&4 and int(s['sh_size'])]
 def owned(address,size):return any(a<=address and address+size<=a+len(data) for a,data in compiled)
 def code_owned(address):return any(a<=address<a+n for a,n in executable)
 assert not owned(cold.ENTRY,4),'Expected runtime-only executable sections, not an overlaid stock image'
 baseline_receipt=None;baseline_receipt_sha=None
 if final_elf is not None:
  reference=Path(production).parent/'retired-keyboard-boot-checks.json';baseline_receipt=json.loads(reference.read_text());baseline_receipt_sha=hashlib.sha256(reference.read_bytes()).hexdigest()
  assert baseline_receipt['candidate_object_sha256']==hashlib.sha256(production.read_bytes()).hexdigest() and not baseline_receipt['actual_packed_executable']
 class RuntimeCold(cold.Cold):
  def __init__(self,retired,fill,builtin=0,fail_service=None,expanded=True):
   self.custom=[];self.cached_setters=[];self.private_entries=0;self.packed_reads=0;self.expanded=expanded
   super().__init__(raw,pages,retired,fill,builtin,6,fail_service,compiled)
   # Cold poisons retired data. Restore only verified runtime ELF allocations.
   for address,data in compiled:self.cpu.mem_write(address,data)
   self.cpu.mem_write(cold.ENTRY,bytes.fromhex('ff207047') if retired else raw[cold.ENTRY-cold.ram.BIAS:cold.ENTRY-cold.ram.BIAS+4])
   self.cpu.mem_write(cold.ram.LENGTH_WORD,struct.pack('<I',cold.ram.PROPOSED_LENGTH if expanded else cold.ram.STOCK_LENGTH))
  def poison_read(self,cpu,access,address,size,value,ignored):
   if self.retired and address<cold.RETIRED[1] and address+size>cold.RETIRED[0]:
    if owned(address,size) and code_owned(cpu.reg_read(UC_ARM_REG_PC)):
     self.packed_reads+=1;return
   super().poison_read(cpu,access,address,size,value,ignored)
  def code(self,cpu,address,size,ignored):
   args=[cpu.reg_read(r) for r in cold.REGS]
   if address==(symbols['runtime_ticks']&~1):raise AssertionError('Pre-scheduler clock call')
   if address==(symbols['qring_hid_register']&~1):self.private_entries+=1;self.phase='custom'
   if address==0x4926 and args[0] in (0x102,0x3600):
    assert args[1] in (0x202,0x203,0x204,0x205,0x212,0x213,0x214) and args[2] in (1,2)
    self.cached_setters.append((args[0],args[1],self.read(args[3],args[2]).hex()))
    status=struct.unpack('<I',self.read(cpu.reg_read(UC_ARM_REG_SP),4))[0];cpu.mem_write(status,b'\0');self.returned();return
   if address==0x83c008 and self.phase=='custom':
    assert args[2]==308 and 0x20e040<=args[0]<0x20e87c and 0x20e040<=args[1]<args[1]+308<=0x20e87c
    callbacks=[args[3],*struct.unpack('<II',self.read(cpu.reg_read(UC_ARM_REG_SP),8))]
    assert callbacks==[symbols[n] for n in ('read_value','write_value','cccd')]
    expected=bytearray(308);schema=self.read(symbols['pwn_keyboard_schema'],77)
    for i in range(11):
     for j,k in enumerate((0,2,3,4,5,18,24)):expected[i*28+k]=schema[i*7+j]
    expected[2*28+7]=2;assert self.read(args[1],308)==expected
    self.custom.append({'out':args[0],'attrs':args[1],'callbacks':callbacks,'attribute_bytes':bytes(expected),'count_before':self.read(0x2077a0,1)[0]})
   if self.retired and cold.RETIRED[0]<=address<cold.RETIRED[1] and code_owned(address):return
   super().code(cpu,address,size,ignored)
  def boot(self):
   lower=self.read(0x207be0,32);heap=self.read(0x20ec00,256)
   self.invoke(symbols['pwn_stock17_ram_initialize']);self.invoke(0x826470);self.invoke(0x8269e4,0)
   assert self.read(0x20db9a,2)==b'\0\0'
   if self.expanded:
    zero=bytearray(3024);struct.pack_into('<I',zero,12,0x50575231);assert self.read(0x20e030,3024)==zero
   self.cpu.mem_write(0x207484,bytes([self.builtin]));self.cpu.mem_write(0x20775c,b'\0');self.cpu.mem_write(0x2077a0,bytes(16));self.phase='services'
   assert self.invoke(symbols['pwn_stock17_services_initialize'])==self.end_result
   expected=4-int(self.fail_service in cold.SERVICES[:4])+int(not self.retired)
   assert self.order==cold.SERVICES[:4]+([] if self.retired else [cold.ENTRY])
   assert self.read(0x2077ac,4)==struct.pack('<I',0x82d065) and self.allocations==[28*(6+2*self.builtin)]
   assert self.private_entries==1 and len(self.cached_setters)==(7 if self.expanded else 0)
   if self.expanded:
    assert len(self.custom)==1;record=self.custom[0];assert record['count_before']==expected and self.read(record['out'],1)==bytes([expected])
    native=self.read(cold.registration.TABLE+28*expected,28)
    assert native[:4]==struct.pack('<BBH',0,expected,308)
    assert struct.unpack_from('<I',native,8)[0]==record['attrs'] and struct.unpack_from('<III',native,16)==tuple(record['callbacks'])
    assert self.read(0x2077a0,1)==bytes([expected+1]) and self.read(record['attrs'],308)==record['attribute_bytes']
    assert self.read(0x20e030,16)==struct.pack('<IIII',0x50574e31,0x20e040,1,0x50575231)
   else:assert not self.custom and self.read(0x2077a0,1)==bytes([expected])
   assert self.read(0x20db9a,2)==b'\0\0' and (not self.retired or self.read(0x209beb,1)==b'\xff' and self.read(0x20dba0,4)==bytes(4))
   before=self.read(0x20e030,3024);table=self.read(cold.registration.TABLE,28*(6+2*self.builtin));setters=len(self.cached_setters);registrations=len(self.custom)
   assert self.invoke(symbols['qring_hid_register'],0)==(expected if self.expanded else 255)
   assert self.read(0x20e030,3024)==before and self.read(cold.registration.TABLE,len(table))==table and len(self.custom)==registrations and len(self.cached_setters)==setters
   assert self.read(0x207be0,32)==lower and self.read(0x20ec00,256)==heap and not self.poison_touches
   return expected
 cases=[]
 for fill in (b'\xa5',b'\x5a\x17\x8e\xc3'):
  for builtin in (0,1):
   retired=RuntimeCold(True,fill,builtin);new=retired.boot();assert new==4
   retained_hash=hashlib.sha256(retired.read(cold.registration.TABLE,112)).hexdigest()
   assert retired.read(0x209be7,4)==bytes(range(4))
   if final_elf is None:
    baseline=RuntimeCold(False,fill,builtin);old=baseline.boot();assert old==5
    assert baseline.read(cold.registration.TABLE,112)==retired.read(cold.registration.TABLE,112)
    assert baseline.read(0x209be7,4)==bytes(range(4))
   else:
    # Packed runtime may occupy the retired maps. Running old HID against
    # those bytes would be an invalid baseline; compare the pinned prior run.
    prior=next(c for c in baseline_receipt['cases'] if c.get('dirty_fill')==fill.hex() and c.get('optional_builtins_modeled')==builtin)
    assert prior['retained_native_records_sha256']==retained_hash;old=prior['actual_keyboard_service_before'];assert old==5
   cases.append({'dirty_fill':fill.hex(),'optional_builtins_modeled':builtin,'legacy_service_retired':True,'actual_keyboard_service_before':old,'actual_keyboard_service_after':new,'retained_native_records_identical':True,'retained_native_records_sha256':retained_hash,'baseline_executed_in_this_run':final_elf is None,'repeated_registration_preserves_state_and_table':True,'packed_runtime_reads':retired.packed_reads,'passed':True})
 for failed in cold.SERVICES[:4]:
  fixture=RuntimeCold(True,b'\xa5',fail_service=failed);assert fixture.boot()==3
  cases.append({'ordinary_service_failure':hex(failed),'actual_keyboard_service':3,'failure_boundary':'existing native registration wrapper rejected before append','passed':True})
 for fill in (b'\xa5',b'\x5a\x17\x8e\xc3'):
  fixture=RuntimeCold(True,fill,expanded=False);fixture.boot();cases.append({'dirty_fill':fill.hex(),'missing_expanded_cold_zero_refuses_private_registration':True,'passed':True})
 return {'cases':cases,'candidate_object_sha256':hashlib.sha256(production.read_bytes()).hexdigest(),'executable_sha256':hashlib.sha256(image.read_bytes()).hexdigest(),'actual_packed_executable':final_elf is not None,
  'fixture_source_sha256':hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),'base_cold_fixture_sha256':hashlib.sha256(source.read_bytes()).hexdigest(),'native_inputs':evidence,'diagnostic_baseline_reference_sha256':baseline_receipt_sha,
  'custom_keyboard_full_boot_proven':True,'scope':'Observed cold BSS/data/overlay, private provider, original service initialization and actual custom runtime/keyboard registration under explicit helper models; no whole-chip boot or radio claim',
  'substitutions':['Existing ROM copy/clear/compare/log boundaries','Native table allocator returns synthetic storage','Server-init platform readiness boundary returns1; hardware readiness not proved','Optional builtin initializer body; no claim its services are installed','Stock feature/auxiliary profile/final-initializer subhelper bodies','Seven cached configuration setter status0 results, no native submission/completion','Existing attribute-count arithmetic quotient','Four explicit ordinary registration failure boundaries'],
  'pre_scheduler_clock_calls':0,'actual_native_registration_and_retained_runtime_attributes':True,'original_general_callback_preserved':True,'actual_async_activation_executed':False,'actual_hardware_stack_ready_proven':False,'hardware_tested':False,'flash_ready':False}

if __name__=='__main__':
 import argparse,sys,tempfile
 here=Path(__file__).resolve().parent;sys.path.insert(0,str(here))
 spec=importlib.util.spec_from_file_location('runtime_preparation',here/'prepare.py');p=importlib.util.module_from_spec(spec);spec.loader.exec_module(p)
 parser=argparse.ArgumentParser();parser.add_argument('--object',type=Path,default=here/'input-provider-integration/r11c-input-providers-candidate-m0.o');parser.add_argument('--final-elf',type=Path);parser.add_argument('--output',type=Path)
 args=parser.parse_args()
 with tempfile.TemporaryDirectory(prefix='pwn-retired-keyboard-',dir='/tmp') as temporary:
  report=check_retired_keyboard_boot(p.run,p.LLD,args.object,Path(temporary),p.ROOT,args.final_elf)
 output=args.output or args.object.parent/('packed-keyboard-boot-checks.json' if args.final_elf else 'retired-keyboard-boot-checks.json')
 output.write_text(json.dumps(report,indent=2)+'\n');print(json.dumps({'cases':len(report['cases']),'executable_sha256':report['executable_sha256'],'actual_packed_executable':report['actual_packed_executable'],'custom_keyboard_full_boot_proven':True,'flash_ready':False}))
