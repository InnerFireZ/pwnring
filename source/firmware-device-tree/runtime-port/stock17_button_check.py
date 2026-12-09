"""Ordinary physical source adapters; no owner/auth policy or retained-count sequence replay."""
import hashlib,importlib.util,io,json,struct,sys
from elftools.elf.elffile import ELFFile
from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB,CS_MODE_MCLASS
from unicorn import UC_HOOK_CODE
from unicorn.arm_const import *
from stock17_name_check import bl
PIN='2d0f480efde36a17bdd1896020fff2a4f2b3105da72077b1d0b9664a29aaf1c2'
SLOT=0x20eb28;STOCK=0x208594;STATE=0x20e040
SAVED=[UC_ARM_REG_R4,UC_ARM_REG_R5,UC_ARM_REG_R6,UC_ARM_REG_R7,UC_ARM_REG_R8,UC_ARM_REG_R9,UC_ARM_REG_R10,UC_ARM_REG_R11]
HOOKS={0x83b5e4:('fff7aaff','pwn_stock17_button_gpio'),0x83b536:('eef7abfb','pwn_stock17_button_timer'),0x83b4f8:('fff756fe','pwn_stock17_button_short'),0x83b4dc:('fdf7f5fa','pwn_stock17_button_hold')}
def check_button(run,flags,linker,objects,temp,root,definitions=()):
 sys.path.insert(0,str(root/'analysis/r11c-1304-stock/platform-port'));import check_stock_ports as stock
 raw=stock.ORIGINAL.read_bytes();assert hashlib.sha256(raw).hexdigest()==PIN;stock.validate(raw);ram,boot,_=stock.initialize(raw)
 assert raw[0x83b470-0x825fb0:0x83b478-0x825fb0]==bytes.fromhex('9949002008727047')
 for site,(data,_) in HOOKS.items():assert raw[site-0x825fb0:site-0x825fb0+4]==bytes.fromhex(data)
 # Conservative aligned decoding/literal scan: no known entry or interior references.
 md=Cs(CS_ARCH_ARM,CS_MODE_THUMB|CS_MODE_MCLASS);references=[]
 for offset in range(0x450,len(raw)-4,2):
  address=0x825fb0+offset;word=struct.unpack_from('<I',raw,offset)[0]
  if 0x83b470<=word&~1<0x83b478:references.append((address,word))
  for inst in md.disasm(raw[offset:offset+4],address,count=1):
   if inst.mnemonic.startswith('b') and inst.op_str.startswith('#'):
    try:target=int(inst.op_str[1:],0)
    except ValueError:continue
    if 0x83b470<=target<0x83b478:references.append((address,target))
 assert not references
 path=root/'analysis/r11c-1304-stock/clock-api-probe/independent-review/check_clock_abi.py';spec=importlib.util.spec_from_file_location('physical_clock_fixture',path);clock=importlib.util.module_from_spec(spec);spec.loader.exec_module(clock)
 probe=root/'analysis/r11c-1304-stock/clock-api-probe';inputs=clock.load_native_clock_capture(probe/'fourth-pass',probe/'fifth-pass');pages,_=clock.captured_clock()
 descriptor=temp/'button-layout.c';layout=temp/'button-layout.o'
 descriptor.write_text('#include '+json.dumps(str(root/'analysis/r11c-1304-stock/runtime-port/private_store.h'))+'\n#include '+json.dumps(str(root/'analysis/r11c-1304-stock/runtime-port/event_queue.h'))+'\nconst unsigned op=offsetof(struct orbit_runtime,operational),freq=offsetof(struct orbit_runtime,clock)+offsetof(struct orbit_clock,frequency),epoch=offsetof(struct runtime_event_queue,epoch);\n')
 run([*flags,'-c',descriptor,'-o',layout]);le=ELFFile(io.BytesIO(layout.read_bytes()));offsets={}
 for name in ['op','freq','epoch']:
  s=le.get_section_by_name('.symtab').get_symbol_by_name(name)[0];offsets[name]=struct.unpack_from('<I',le.get_section(s['st_shndx']).data(),int(s['st_value']))[0]
 script=temp/'button.ld';script.write_text('SECTIONS { .text 0x850000 : { *(.text*) } .rodata : { *(.rodata*) } .ARM.exidx : { *(.ARM.exidx*) } .bss.pwn_event_queue 0x20e87c (NOLOAD) : { *(.bss.pwn_event_queue) } }')
 image=temp/'button.elf';run([linker,'-T',script,'--entry=pwn_stock17_button_gpio',*definitions,*objects,'-o',image]);elf=ELFFile(io.BytesIO(image.read_bytes()));symbols={s.name:int(s['st_value']) for s in elf.get_section_by_name('.symtab').iter_symbols()}
 code=[(int(s['sh_addr']),s.data()) for s in elf.iter_sections() if int(s['sh_flags'])&2 and s['sh_type']!='SHT_NOBITS' and int(s['sh_size'])]
 def setup(operative=1,ready=1,forced_provider=None):
  cpu=stock.setup(raw,ram,boot);cpu.mem_map(0x850000,0x30000);cpu.mem_map(0x40001000,0x1000);cpu.mem_map(0x40010000,0x1000)
  for address,data in code:cpu.mem_write(address,data)
  for address,data in pages.items():cpu.mem_write(address,data)
  for address,record in inputs.items():cpu.mem_write(address,record['data'])
  cpu.mem_write(0x826730,struct.pack('<I',0x64ac));cpu.mem_write(0x20e030,bytes(3024));cpu.mem_write(0x20e030,struct.pack('<IIII',0x50574e31,STATE,1,0x50575231 if ready else 0));cpu.mem_write(STATE+offsets['op'],bytes([operative]));cpu.mem_write(STATE+offsets['freq'],struct.pack('<H',1000));cpu.mem_write(STOCK,b'\0\0\0');cpu.mem_write(0x20e87c+offsets['epoch'],struct.pack('<I',7))
  for site,(_,name) in HOOKS.items():cpu.mem_write(site,bl(site,symbols[name]))
  cpu.mem_write(0x83b470,bytes.fromhex('08b5')+bl(0x83b472,symbols['pwn_stock17_button_release'])+bytes.fromhex('08bd'))
  v={'eligible':1,'blocked':0,'accept':1,'stop':0};seen={'producer':[],'stock':[],'timer':[],'clock':[],'gpio':[]}
  def ret(value=0):cpu.reg_write(UC_ARM_REG_R0,value);cpu.reg_write(UC_ARM_REG_PC,cpu.reg_read(UC_ARM_REG_LR))
  def hook(c,address,size,user):
   a,b,d,e=[c.reg_read(r) for r in [UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_R2,UC_ARM_REG_R3]]
   if address==v['stop']:c.emu_stop();return
   if forced_provider is not None and address==(symbols['runtime_private_store_port']&~1):ret(forced_provider)
   elif address==0x838fc2:assert a==9;ret(1)
   elif address==0x8390d2:assert a==9;ret()
   elif address==0x839c4e:assert a==9;ret(0x200)
   elif address in (0x839c22,0x839c3c,0x839c34):seen['gpio'].append((address,a,b));ret(0x55667788 if address==0x839c3c else 0)
   elif address==0x838f34:assert a==9 and b in (0,1) and d==0;seen['gpio'].append((address,a,b));ret()
   elif address==0x83ae18:ret(v['eligible'])
   elif address==0x83ae62:ret(v['blocked'])
   elif address==0x829c90:
    assert b==0x83b49b and d==250 and e==0;seen['timer'].append((a,b,d,e,c.reg_read(UC_ARM_REG_PRIMASK)));ret(0x12345678)
   elif address==(symbols['runtime_ticks']&~1):seen['clock'].append((c.reg_read(UC_ARM_REG_IPSR),c.reg_read(UC_ARM_REG_PRIMASK)))
   elif address==(symbols['qring_button_produce']&~1):
    assert c.reg_read(UC_ARM_REG_IPSR)==0 and c.reg_read(UC_ARM_REG_PRIMASK)==0
    epoch,started=struct.unpack('<II',bytes(c.mem_read(c.reg_read(UC_ARM_REG_SP),8)));seen['producer'].append((a,b,d&0xffff,e&0xffff,epoch,started));ret(v['accept'])
   elif address in (0x83b1a8,0x838aca):seen['stock'].append((address,a,b&0xffff,d&0xffff));ret()
   elif address<0x40000 and address!=0x1000:
    assert any(start<=address and address+size<=start+len(data) for start,data in pages.items()) or any(start<=address and address+size<=start+len(r['data']) for start,r in inputs.items()),hex(address)
  cpu.hook_add(UC_HOOK_CODE,hook)
  def call(entry,*args,exception=0,mask=0,stop=0x1000):
   for r,value in zip([UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_R2,UC_ARM_REG_R3],args):cpu.reg_write(r,value&0xffffffff)
   for i,r in enumerate(SAVED):cpu.reg_write(r,0xa5000000+i)
   cpu.reg_write(UC_ARM_REG_IPSR,exception);cpu.reg_write(UC_ARM_REG_PRIMASK,mask);cpu.reg_write(UC_ARM_REG_SP,0x203000);cpu.reg_write(UC_ARM_REG_LR,0x1001);cpu.mem_write(0x202d00,b'\x5a'*32)
   v['stop']=stop;cpu.emu_start(entry|1,stop,count=30000)
   assert cpu.reg_read(UC_ARM_REG_PC)==stop and cpu.reg_read(UC_ARM_REG_SP)==0x203000
   assert [cpu.reg_read(r) for r in SAVED]==[0xa5000000+i for i in range(8)] and bytes(cpu.mem_read(0x202d00,32))==b'\x5a'*32
   assert cpu.reg_read(UC_ARM_REG_IPSR)==exception and cpu.reg_read(UC_ARM_REG_PRIMASK)==mask
   return cpu.reg_read(UC_ARM_REG_R0)
  def ms(value):assert value%10==0;cpu.mem_write(0x20134c,struct.pack('<I',value//10))
  def gpio(high,time):ms(time);cpu.mem_write(0x40001050,struct.pack('<I',0x200 if high else 0));return call(0x83b5ce,exception=16)
  return cpu,v,seen,call,ms,gpio
 cases=[]
 cpu,v,seen,call,ms,gpio=setup();assert gpio(1,100)==1;assert struct.unpack('<III4B',bytes(cpu.mem_read(SLOT,16)))[:4]==(100,7,0,1);assert seen['clock']==[(16,1)] and not seen['producer'];assert seen['timer'][0][-1]==0
 cpu.mem_write(STOCK+2,b'\x03');gpio(1,500);assert struct.unpack('<I',bytes(cpu.mem_read(SLOT,4)))[0]==100 and len(seen['clock'])==1
 gpio(0,600);assert cpu.mem_read(STOCK,3)==b'\0\x01\x03' and cpu.mem_read(SLOT+12,1)==b'\x02';call(symbols['pwn_stock17_button_short'],0x0f);assert seen['producer']==[(0,0x0f,0,0,7,100)] and not seen['stock']
 cases.append({'case':'accepted_irq_down_duplicate_high_actual_low_completed_short','passed':True})
 for operative,ready,forced in [(0,1,None),(1,0,0x20e030),(1,1,0x20e031)]:
  cpu,v,seen,call,ms,gpio=setup(operative,ready,forced)
  if not ready or forced:cpu.mem_write(SLOT,b'\xa5'*16)
  before=bytes(cpu.mem_read(SLOT,16));gpio(1,100)
  assert not seen['clock'] and not seen['producer'] and len(seen['timer'])==1
  if not ready or forced:assert bytes(cpu.mem_read(SLOT,16))==before
  else:assert cpu.mem_read(SLOT+12,1)==b'\0'
  cases.append({'case':'pre_app_or_dirty_unaligned_refusal','operative':operative,'ready':ready,'forced_provider':forced,'passed':True})
 for key,value in [('eligible',0),('blocked',1)]:
  cpu,v,seen,call,ms,gpio=setup();v[key]=value;before=bytes(cpu.mem_read(STOCK,3));gpio(1,100);assert bytes(cpu.mem_read(STOCK,3))==before and not seen['timer'] and not seen['clock'];cases.append({'case':'native_eligibility_refusal','gate':key,'passed':True})
 cpu,v,seen,call,ms,gpio=setup();cpu.mem_write(STOCK,b'\0\x01\x03');gpio(1,100);assert not seen['clock'] and cpu.mem_read(SLOT+12,1)==b'\0' and cpu.mem_read(STOCK,3)==b'\x01\x01\x03';cases.append({'case':'synthetic_dirty_idle_refuses_new_origin_without_poll_replay','passed':True})
 for exception,mask,time,expect in [(16,0,2000,False),(0,1,2000,False),(0,0,1000,False),(0,0,1900,True)]:
  cpu,v,seen,call,ms,gpio=setup();gpio(1,100);ms(time);call(symbols['pwn_stock17_button_hold'],0x12,-123,456,exception=exception,mask=mask)
  assert bool(seen['producer'])==expect and bool(seen['stock'])!=expect
  if expect:assert seen['producer'][0]==(1,0x12,(-123)&0xffff,456,7,100)
  cases.append({'case':'hold_context_and_real_elapsed_guard','ipsr':exception,'primask':mask,'ms':time,'emitted':expect,'passed':True})
 cpu,v,seen,call,ms,gpio=setup();gpio(1,100);ms(5000);call(symbols['pwn_stock17_button_hold'],0x13,0,0);assert seen['producer']==[(1,0x13,0,0,7,100)];cases.append({'case':'long_hold_real_elapsed','passed':True})
 cpu,v,seen,call,ms,gpio=setup();gpio(1,100);cpu.mem_write(0x20e87c+offsets['epoch'],struct.pack('<I',8));ms(2000);call(symbols['pwn_stock17_button_hold'],0x12,0,0);assert not seen['producer'] and seen['stock'];assert struct.unpack('<I',bytes(cpu.mem_read(SLOT+4,4)))[0]==7;cases.append({'case':'epoch_snapshot_not_retagged','passed':True})
 cpu,v,seen,call,ms,gpio=setup();gpio(1,100);v['accept']=0;ms(2000);call(symbols['pwn_stock17_button_hold'],0x12,0,0);assert len(seen['producer'])==len(seen['stock'])==1;cases.append({'case':'producer_refusal_stock_once','passed':True})
 cpu,v,seen,call,ms,gpio=setup();gpio(1,0);gpio(0,50);call(symbols['pwn_stock17_button_short'],0x11);assert seen['producer']==[(0,0x11,0,0,7,0)];cases.append({'case':'genuine_zero_timestamp_uses_explicit_validity','passed':True})
 cpu,v,seen,call,ms,gpio=setup();gpio(1,4294967280);gpio(0,4294967320);call(0x83b4f8,0x0f,stop=0x83b4fc);assert seen['producer']==[(0,0x0f,0,0,7,0xfffffff0)];cases.append({'case':'actual_short_bl_and_modulo32_clock_wrap','passed':True})
 cpu,v,seen,call,ms,gpio=setup();gpio(1,100);ms(2000);call(0x83b4dc,0x12,0xff85,456,stop=0x83b4e0);assert seen['producer']==[(1,0x12,0xff85,456,7,100)];cases.append({'case':'actual_hold_bl_arguments_and_abi','passed':True})
 cpu,v,seen,call,ms,gpio=setup();gpio(1,100);gpio(0,200);call(symbols['pwn_stock17_button_short'],0x0f,mask=1);call(symbols['pwn_stock17_button_short'],0x0f);assert not seen['producer'] and len(seen['stock'])==2;cases.append({'case':'masked_short_falls_back_and_consumes_origin','passed':True})
 cpu,v,seen,call,ms,gpio=setup();gpio(1,100);gpio(0,1850);call(symbols['pwn_stock17_button_short'],0x0f);assert not seen['producer'] and len(seen['stock'])==1;cases.append({'case':'short_elapsed_boundary_refuses','passed':True})
 for hold,cause in [(0,0x99),(1,0x14)]:
  cpu,v,seen,call,ms,gpio=setup();gpio(1,100)
  if not hold:gpio(0,200)
  ms(6000);call(symbols['pwn_stock17_button_hold'] if hold else symbols['pwn_stock17_button_short'],cause,0,0);assert not seen['producer'] and len(seen['stock'])==1;cases.append({'case':'unrecognized_stock_cause_preserved','hold':hold,'cause':cause,'passed':True})
 cpu,v,seen,call,ms,gpio=setup();gpio(1,100);cpu.reg_write(UC_ARM_REG_R3,0xdeadbeef);ticks=len(seen['clock']);assert call(0x83b470)==0;assert cpu.reg_read(UC_ARM_REG_R3)==0xdeadbeef and cpu.mem_read(STOCK,3)==b'\0\x01\0' and cpu.mem_read(SLOT+12,1)==b'\0' and len(seen['clock'])==ticks;cases.append({'case':'actual_aligned_release_trampoline_and_cancel','passed':True})
 for address,data in [(0x201580,struct.pack('<I',0x5001)),(0x20037d,b'\x01'),(0x200484,struct.pack('<I',200))]:
  cpu,v,seen,call,ms,gpio=setup();cpu.mem_write(address,data);gpio(1,100);assert not seen['clock'] and not seen['producer'] and cpu.mem_read(SLOT+12,1)==b'\0';cases.append({'case':'unknown_irq_clock_path_refused','address':hex(address),'passed':True})
 assert hashlib.sha256(stock.ORIGINAL.read_bytes()).hexdigest()==PIN
 return {'source_sha256':PIN,'cases':cases,'storage_address':'20eb28','storage_bytes':16,'private_total_bytes':2824,'private_free_bytes':200,'known_release_entry_or_interior_references':references,'required_hooks':{hex(a):{'original_bytes':v[0],'replacement':v[1]} for a,v in HOOKS.items()},'release_trampoline':{'address':'83b470','original_bytes':'9949002008727047','prefix':'08b5','call_site':'83b472','replacement':'pwn_stock17_button_release','suffix':'08bd'},'actual_native_gpio_press_and_release_trampoline_executed':True,'captured_clock_kernel_math_executed_in_masked_system_context':True,'callbacks_enqueue_only_in_normal_unmasked_thread':True,'app_identity_not_claimed_for_producer':True,'counter_retention_or_owner_auth_behavior_reproduced':False,'substitutions':['GPIO peripheral helper results','original physical timer acceptance','queue-producer acceptance only; no policy/owner/claim execution','stock action call boundaries'],'actual_irq_delivery_or_timer_liveness_proven':False,'hardware_tested':False,'flash_ready':False}
