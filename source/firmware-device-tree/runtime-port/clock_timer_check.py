"""Native brightness constructor and bounded timer/RTC contract evidence; no device."""
import hashlib,io,struct,sys
from elftools.elf.elffile import ELFFile
from unicorn import UC_HOOK_CODE
from unicorn.arm_const import UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_R2,UC_ARM_REG_R3,UC_ARM_REG_SP,UC_ARM_REG_LR,UC_ARM_REG_PC,UC_ARM_REG_R4,UC_ARM_REG_R5,UC_ARM_REG_R6,UC_ARM_REG_R7,UC_ARM_REG_R8,UC_ARM_REG_R9,UC_ARM_REG_R10,UC_ARM_REG_R11
PINNED='2d0f480efde36a17bdd1896020fff2a4f2b3105da72077b1d0b9664a29aaf1c2'
def check_clock_timer(run,linker,objects,temp,root,definitions=()):
 sys.path.insert(0,str(root/'analysis/r11c-1304-stock/platform-port'))
 import check_stock_ports as stock
 raw=stock.ORIGINAL.read_bytes();assert hashlib.sha256(raw).hexdigest()==PINNED;stock.validate(raw);ram,boot,_=stock.initialize(raw)
 assert struct.unpack_from('<I',raw,0x83b1dc-0x825fb0)[0]==0x20dbc0
 image=temp/'brightness-abi-test.elf';run([linker,'-Ttext=0x850000','--entry=runtime_brightness_on',*definitions,*objects,'-o',image])
 elf=ELFFile(io.BytesIO(image.read_bytes()));symbols={s.name:int(s['st_value']) for s in elf.get_section_by_name('.symtab').iter_symbols()}
 code=[(int(s['sh_addr']),s.data()) for s in elf.iter_sections() if int(s['sh_flags'])&2 and s['sh_type']!='SHT_NOBITS' and int(s['sh_size'])]
 brightness=[];timer=[];regs=[UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_R2,UC_ARM_REG_R3]
 for on,off in [(0,0),(3,21),(1,255),(255,1)]:
  cpu=stock.setup(raw,ram,boot);cpu.mem_map(0x850000,0x30000)
  for address,data in code:cpu.mem_write(address,data)
  cpu.mem_write(0x20dbc3,bytes([on,off]));before=bytes(cpu.mem_read(0x20dbbf,12));frames=[]
  def returned(value=None):
   if value is not None:cpu.reg_write(UC_ARM_REG_R0,value)
   cpu.reg_write(UC_ARM_REG_PC,cpu.reg_read(UC_ARM_REG_LR))
  def hook(c,address,size,ignored):
   if address==0x828cce:
    frames.append(bytes(c.mem_read(c.reg_read(UC_ARM_REG_SP)+8,2)));returned(1)
   elif address==0x83afc4:returned()
   elif address<0x40000 and address!=0x1000:raise AssertionError(hex(address))
  cpu.hook_add(UC_HOOK_CODE,hook)
  for name,value in [('runtime_brightness_on',on),('runtime_brightness_off',off)]:
   cpu.reg_write(UC_ARM_REG_SP,0x203000);cpu.reg_write(UC_ARM_REG_LR,0x1001);stock.call(cpu,symbols[name]);assert cpu.reg_read(UC_ARM_REG_R0)==value and cpu.reg_read(UC_ARM_REG_SP)==0x203000
  cpu.reg_write(UC_ARM_REG_LR,0x1001);stock.call(cpu,0x83afe6)
  assert frames==[bytes([on,off])] and bytes(cpu.mem_read(0x20dbbf,12))==before
  brightness.append({'on':on,'off':off,'native_constructor_matches_compiled_getters':True,'stock_neighbors_preserved':True,'passed':True})
 # Native helper829c90: actual return/forwarding, with all three ROM calls modeled.
 for existing,created,started,reload in [(1,0,0,0),(1,0,1,1),(0,0,0,1),(0,0,1,1),(0,1,0,1),(0,1,1,1)]:
  cpu=stock.setup(raw,ram,boot);cpu.mem_write(0x202000,struct.pack('<I',0x202400 if existing else 0));seen=[];guard=bytes(cpu.mem_read(0x201ffc,12))
  def returned(value):cpu.reg_write(UC_ARM_REG_R0,value);cpu.reg_write(UC_ARM_REG_PC,cpu.reg_read(UC_ARM_REG_LR))
  def hook(c,address,size,ignored):
   args=[c.reg_read(r) for r in regs]
   if address==0x13634:
    a,name,timer_id,interval=args;periodic,callback=struct.unpack('<II',bytes(c.mem_read(c.reg_read(UC_ARM_REG_SP),8)))
    assert a==0x202000 and timer_id==1 and interval==20 and periodic==reload and callback==0x850101
    assert bytes(c.mem_read(name,16))==b'qc_timer_restart';seen.append('create')
    if created:c.mem_write(a,struct.pack('<I',0x202400))
    returned(created)
   elif address==0x13670:assert args[0]==0x202000;seen.append('start');returned(started)
   elif address==0x13694:assert args[:2]==[0x202000,20];seen.append('restart');returned(started)
   elif address<0x40000 and address!=0x1000:raise AssertionError(hex(address))
  cpu.hook_add(UC_HOOK_CODE,hook);stock.call(cpu,0x829c90,0x202000,0x850101,20,reload)
  assert seen==(['restart'] if existing else ['create','start']) and cpu.reg_read(UC_ARM_REG_R0)==started and cpu.reg_read(UC_ARM_REG_SP)==0x203000
  after=bytes(cpu.mem_read(0x201ffc,12));assert after[:4]==guard[:4] and after[8:]==guard[8:]
  timer.append({'existing':bool(existing),'create_result':created,'start_restart_result':started,'reload':bool(reload),'calls':seen,'native_ignores_create_failure':not existing and not created,'passed':True})
 assert [struct.unpack_from('<I',raw,a-0x825fb0)[0] for a in (0x827a8c,0x827a90,0x827a94,0x827a98)]==[0x40000100,0x2089a4,0x2001e0,0x209a68]
 assert hashlib.sha256(stock.ORIGINAL.read_bytes()).hexdigest()==PINNED
 return {'brightness_cases':brightness,'timer_cases':timer,'original_sha256':PINNED,
  'brightness_source_bytes':['20dbc3','20dbc4'],'brightness_ram_reads_proven':True,
  'timer_helper_entry':'829c90','timer_rom_calls':['13634 create6args','13670 start1arg','13694 restart2args'],
  'native_unguarded_helper_selected_for_timer_port':False,'rtc_evidence':'Native8279f2 reads40000130 and selects32000/32768 from2001ec but converts to seconds/rebased offsets; not a ticks API.',
  'missing_timer_facts':['ROM create/start failure/handle contract','callback scheduler/context and liveness','APP wake integration'],
  'rejected_raw_rtc_missing_facts':['counter reset/wrap and monotonic lifetime','2001ec frequency-source immutability or rebase protocol'],
  'actual_hardware_or_timebase_proven':False,'hardware_activated':False}

def check_selected_timer(run,linker,objects,temp,root,definitions=()):
 sys.path.insert(0,str(root/'analysis/r11c-1304-stock/platform-port'))
 import check_stock_ports as stock
 raw=stock.ORIGINAL.read_bytes();assert hashlib.sha256(raw).hexdigest()==PINNED;stock.validate(raw);ram,boot,_=stock.initialize(raw)
 assert raw[0x829cd4-0x825fb0:0x829cd4-0x825fb0+17]==b'qc_timer_restart\0'
 image=temp/'guarded-timer-test.elf';run([linker,'-Ttext=0x850000','--entry=runtime_timer_start',*definitions,*objects,'-o',image])
 elf=ELFFile(io.BytesIO(image.read_bytes()));symbols={s.name:int(s['st_value']) for s in elf.get_section_by_name('.symtab').iter_symbols()}
 code=[(int(s['sh_addr']),s.data()) for s in elf.iter_sections() if int(s['sh_flags'])&2 and s['sh_type']!='SHT_NOBITS' and int(s['sh_size'])]
 regs=[UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_R2,UC_ARM_REG_R3];saved=[UC_ARM_REG_R4,UC_ARM_REG_R5,UC_ARM_REG_R6,UC_ARM_REG_R7,UC_ARM_REG_R8,UC_ARM_REG_R9,UC_ARM_REG_R10,UC_ARM_REG_R11]
 results=[]
 cases=[('null_handle',0,0,0x850101,20,1,1,1,1),('occupied_handle',0x202000,1,0x850101,20,1,1,1,1),
        ('null_callback',0x202000,0,0,20,1,1,1,1),('zero_interval',0x202000,0,0x850101,0,1,1,1,1),
        ('wrong_interval',0x202000,0,0x850101,19,1,1,1,1),
        ('create_failure',0x202000,0,0x850101,20,0,0,1,1),
        ('create_failure_nonnull_output',0x202000,0,0x850101,20,0,1,1,1),
        ('create_true_null_output',0x202000,0,0x850101,20,1,0,1,1),
        ('start_failure_cleanup_true',0x202000,0,0x850101,20,1,1,0,1),
        ('start_failure_cleanup_false',0x202000,0,0x850101,20,1,1,0,0),
        ('started_periodic',0x202000,0,0x850101,20,1,1,1,1)]
 for name,handle,existing,callback,ms,created,nonnull,started,deleted in cases:
  cpu=stock.setup(raw,ram,boot);cpu.mem_map(0x850000,0x30000)
  for address,data in code:cpu.mem_write(address,data)
  cpu.mem_write(0x201ffc,b'LEFT'+struct.pack('<I',0x202400 if existing else 0)+b'RIGHT');before=bytes(cpu.mem_read(0x201ffc,13));seen=[]
  for i,reg in enumerate(saved):cpu.reg_write(reg,0xa5000000+i)
  def returned(value):cpu.reg_write(UC_ARM_REG_R0,value);cpu.reg_write(UC_ARM_REG_PC,cpu.reg_read(UC_ARM_REG_LR))
  def hook(c,address,size,user):
   args=[c.reg_read(r) for r in regs]
   if address==0x13634:
    assert args==[handle,0x829cd4,1,20]
    assert struct.unpack('<II',bytes(c.mem_read(c.reg_read(UC_ARM_REG_SP),8)))==(1,callback)
    seen.append('create')
    if nonnull:c.mem_write(handle,struct.pack('<I',0x202400))
    returned(created)
   elif address==0x13670:
    assert args[0]==handle and bytes(c.mem_read(handle,4))==struct.pack('<I',0x202400)
    seen.append('start');returned(started)
   elif address==0x136e0:
    assert args[0]==handle;seen.append('delete')
    if deleted:c.mem_write(handle,bytes(4))
    returned(deleted)
   elif address<0x40000 and address!=0x1000:raise AssertionError(hex(address))
  cpu.hook_add(UC_HOOK_CODE,hook);stock.call(cpu,symbols['runtime_timer_start'],handle,callback,ms)
  eligible=bool(handle and not existing and callback and ms==20)
  expected=[] if not eligible else ['create'] if not created or not nonnull else ['create','start']+([] if started else ['delete'])
  assert seen==expected and cpu.reg_read(UC_ARM_REG_R0)==int(eligible and created and nonnull and started),(name,seen)
  after=bytes(cpu.mem_read(0x201ffc,13));assert after[:4]==before[:4] and after[8:]==before[8:]
  assert cpu.reg_read(UC_ARM_REG_SP)==0x203000 and [cpu.reg_read(r) for r in saved]==[0xa5000000+i for i in range(8)]
  results.append({'case':name,'calls':seen,'passed':True})
 assert hashlib.sha256(stock.ORIGINAL.read_bytes()).hexdigest()==PINNED
 return {'original_sha256':PINNED,'cases':results,'source_port':'runtime_timer_start',
         'native_helper_imports':['13634 create6args','13670 start1arg','136e0 delete1arg'],
         'period_ms':20,'periodic':True,'create_failure_never_started':True,
         'rom_api_results_and_handle_updates_modeled':True,'actual_callback_context_or_liveness_proven':False,
         'hardware_activated':False,'flash_ready':False}

def check_selected_frequency(run,linker,objects,temp,root,definitions=()):
 sys.path.insert(0,str(root/'analysis/r11c-1304-stock/platform-port'))
 import check_stock_ports as stock
 raw=stock.ORIGINAL.read_bytes();assert hashlib.sha256(raw).hexdigest()==PINNED;stock.validate(raw);ram,boot,_=stock.initialize(raw)
 image=temp/'frequency-source-test.elf';run([linker,'-Ttext=0x850000','--entry=runtime_frequency',*definitions,*objects,'-o',image])
 elf=ELFFile(io.BytesIO(image.read_bytes()));symbols={s.name:int(s['st_value']) for s in elf.get_section_by_name('.symtab').iter_symbols()}
 code=[(int(s['sh_addr']),s.data()) for s in elf.iter_sections() if int(s['sh_flags'])&2 and s['sh_type']!='SHT_NOBITS' and int(s['sh_size'])]
 cpu=stock.setup(raw,ram,boot);cpu.mem_map(0x850000,0x30000);cpu.mem_map(0x40000000,0x1000)
 for address,data in code:cpu.mem_write(address,data)
 cpu.mem_write(0x40000130,struct.pack('<I',0x12345678));cpu.mem_write(0x2089a8,bytes(8));cpu.mem_write(0x209a68,bytes(4));selected=[]
 def hook(c,address,size,ignored):
  if address==0x83d57e:selected.append(c.reg_read(UC_ARM_REG_R1))
  elif address<0x40000 and address!=0x1000:raise AssertionError(hex(address))
 cpu.hook_add(UC_HOOK_CODE,hook)
 for source in range(256):
  cpu.mem_write(0x2001e8,b'LEFT'+bytes([source])+b'RIGHT');before=bytes(cpu.mem_read(0x2001e8,10))
  cpu.reg_write(UC_ARM_REG_LR,0x1001);stock.call(cpu,symbols['runtime_frequency'])
  assert cpu.reg_read(UC_ARM_REG_R0)==(32768 if source==0 else 32000 if source==1 else 0)
  cpu.reg_write(UC_ARM_REG_LR,0x1001);stock.call(cpu,0x8279f2)
  assert selected[-1]==(32768 if source==0 else 32000)
  assert bytes(cpu.mem_read(0x2001e8,10))==before and cpu.reg_read(UC_ARM_REG_SP)==0x203000
 assert hashlib.sha256(stock.ORIGINAL.read_bytes()).hexdigest()==PINNED
 return {'original_sha256':PINNED,'source_port':'runtime_frequency','config_source':'0x2001ec',
         'all256_config_values_checked':True,'supported_values':{'0':32768,'1':32000},
         'unsupported_values_refuse_initialization':True,'actual_native_selection_executed':True,
         'rtc_register_value_modeled':True,'counter_width_reset_or_frequency_immutability_proven':False,
         'hardware_activated':False,'flash_ready':False}
