"""Offline compiled name port + exact stock constructor/setters. No device IO."""
import hashlib,io,struct,sys
from elftools.elf.elffile import ELFFile
from unicorn import UC_HOOK_CODE
from unicorn.arm_const import UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_R2,UC_ARM_REG_R3,UC_ARM_REG_SP,UC_ARM_REG_LR,UC_ARM_REG_PC,UC_ARM_REG_R4,UC_ARM_REG_R5,UC_ARM_REG_R6,UC_ARM_REG_R7,UC_ARM_REG_R8,UC_ARM_REG_R9,UC_ARM_REG_R10,UC_ARM_REG_R11
PIN='2d0f480efde36a17bdd1896020fff2a4f2b3105da72077b1d0b9664a29aaf1c2'
REGS=[UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_R2,UC_ARM_REG_R3]
SAVED=[UC_ARM_REG_R4,UC_ARM_REG_R5,UC_ARM_REG_R6,UC_ARM_REG_R7,UC_ARM_REG_R8,UC_ARM_REG_R9,UC_ARM_REG_R10,UC_ARM_REG_R11]
HOOKS={0x82d40a:('0ef022fd','pwn_stock17_name_get'),0x82d5c4:('0ef0a6fe','pwn_stock17_adv_set'),0x82d5d0:('0ef0a7fc','pwn_stock17_name_set'),0x82d626:('0ef075fe','pwn_stock17_adv_set')}
def bl(site,target):
 d=(target&~1)-(site+4);assert not d&1 and -(1<<22)<=d<(1<<22)
 return struct.pack('<HH',0xf000|((d>>12)&0x7ff),0xf800|((d>>1)&0x7ff))
def check_name(run,linker,objects,temp,root,definitions=(),final=False):
 sys.path.insert(0,str(root/'analysis/r11c-1304-stock/platform-port'));import check_stock_ports as stock
 raw=stock.ORIGINAL.read_bytes();assert hashlib.sha256(raw).hexdigest()==PIN;stock.validate(raw);ram,boot,_=stock.initialize(raw)
 for site,(data,_) in HOOKS.items():assert raw[site-0x825fb0:site-0x825fb0+4]==bytes.fromhex(data)
 script=temp/'name-fixture.ld';script.write_text('SECTIONS { .text 0x850000 : { *(.text*) } .rodata : { *(.rodata*) } .bss.pwn_event_queue 0x20e87c (NOLOAD) : { *(.bss.pwn_event_queue) } }\n')
 image=temp/'name-test.elf';extra=[] if final else ['--defsym=runtime_private_store_port=0x5001']
 run([linker,'-T',script,'--entry=runtime_name_apply',*definitions,*extra,*objects,'-o',image])
 elf=ELFFile(io.BytesIO(image.read_bytes()));symbols={s.name:int(s['st_value']) for s in elf.get_section_by_name('.symtab').iter_symbols()}
 code=[(int(s['sh_addr']),s.data()) for s in elf.iter_sections() if int(s['sh_flags'])&2 and s['sh_type']!='SHT_NOBITS' and int(s['sh_size'])]
 def setup(ready=True,fail=None,patch=True):
  cpu=stock.setup(raw,ram,boot);cpu.mem_map(0x850000,0x30000)
  for address,data in code:cpu.mem_write(address,data)
  cpu.mem_write(0x20e030,bytes(3024));cpu.mem_write(0x20e03c,struct.pack('<I',0x50575231 if ready else 0));cpu.mem_write(0x826730,struct.pack('<I',0x64ac))
  if patch:
   for site,(_,name) in HOOKS.items():cpu.mem_write(site,bl(site,symbols[name]))
  seen=[]
  def readstr(pointer):return bytes(cpu.mem_read(pointer,128)).split(b'\0',1)[0]
  def returned(value=0):cpu.reg_write(UC_ARM_REG_R0,value);cpu.reg_write(UC_ARM_REG_PC,cpu.reg_read(UC_ARM_REG_LR))
  def hook(c,address,size,user):
   a,b,d,e=[c.reg_read(r) for r in REGS]
   if address==0x5000:returned(0x20e030 if ready else 0)
   elif address==0x4926:
    if a==0x103:
     assert b==0x200;seen.append(('mac',));c.mem_write(d,bytes.fromhex('041333473130'));status=e
    else:
     assert (a,b,d) in [(0x3300,0x261,31),(0x3005,0x222,40),(0x3300,0x262,31)]
     seen.append((b,bytes(c.mem_read(e,d))));status=struct.unpack('<I',bytes(c.mem_read(c.reg_read(UC_ARM_REG_SP),4)))[0]
    c.mem_write(status,bytes([7 if len(seen)==fail else 0]));returned()
   elif address in (0x3f914,0x3f918):c.mem_write(a,bytes(b));returned(a)
   elif address==0x3f848:c.mem_write(a,bytes(c.mem_read(b,d)));returned(a)
   elif address==0x3f804:returned(len(readstr(a)))
   elif address==0x83d16c:
    fmt=readstr(d).decode();prefix=readstr(e).decode();args=struct.unpack('<4I',bytes(c.mem_read(c.reg_read(UC_ARM_REG_SP),16)))
    assert fmt=='%s%01X%01X%01X%01X' and prefix=='R11C_' and args==(1,3,0,4),(fmt,prefix,args)
    result=(prefix+''.join(format(i,'X') for i in args)).encode();assert b==24;c.mem_write(a,result+b'\0');returned(len(result))
   elif address==0x5aa8:returned()
   elif address in (0x829690,0x7b32):raise AssertionError('Persistent setter must never run')
   elif address<0x40000 and address!=0x1000:raise AssertionError(hex(address))
  cpu.hook_add(UC_HOOK_CODE,hook)
  def call(name,*args):
   for i,reg in enumerate(SAVED):cpu.reg_write(reg,0xa5000000+i)
   cpu.reg_write(UC_ARM_REG_SP,0x203000);cpu.reg_write(UC_ARM_REG_LR,0x1001);cpu.mem_write(0x202d00,b'\x5a'*32)
   stock.call(cpu,symbols[name],*args)
   assert cpu.reg_read(UC_ARM_REG_SP)==0x203000 and [cpu.reg_read(r) for r in SAVED]==[0xa5000000+i for i in range(8)]
   assert bytes(cpu.mem_read(0x202d00,32))==b'\x5a'*32
   return cpu.reg_read(UC_ARM_REG_R0)
  return cpu,seen,call
 results=[]
 for name in [b'A',b'PWNRing',b'X'*23]:
  cpu,seen,call=setup();cpu.mem_write(0x202000,name+b'\0');assert call('runtime_name_apply',0x202000)==1
  assert seen==[(0x261,bytes([2,1,6,len(name)+1,9])+name+bytes(26-len(name))),(0x222,name+bytes(40-len(name)))],seen
  assert bytes(cpu.mem_read(0x202000,len(name)+1))==name+b'\0'
  results.append({'case':'apply','name_bytes':len(name),'passed':True})
 for name in [None,b'',b' leading',b'trailing ',b'X'*24,b'bad\x1f',b'bad\x7f']:
  cpu,seen,call=setup();cpu.mem_write(0x202000,(name or b'')+b'\0');assert call('runtime_name_apply',0 if name is None else 0x202000)==0 and not seen
  results.append({'case':'invalid_name','value':None if name is None else name.hex(),'passed':True})
 for fail in (1,2):
  cpu,seen,call=setup(fail=fail);cpu.mem_write(0x202000,b'PWNRing\0');assert call('runtime_name_apply',0x202000)==0 and len(seen)==fail
  results.append({'case':'apply_native_failure','setter':fail,'passed':True})
 for fail in [None,1,2,3,4]:
  cpu,seen,call=setup(fail=fail);before=bytes(cpu.mem_read(0x208760,0xe4));assert call('runtime_name_restore')==int(fail is None)
  assert len(seen)==(4 if fail is None else fail),seen
  if fail is None:
   assert seen[1][0]==0x261 and seen[1][1][5:14]==b'R11C_1304'
   assert seen[2]==(0x222,b'R11C_1304'+bytes(31))
   assert seen[3][0]==0x262 and seen[3][1][10:16]==bytes.fromhex('303147331304')
   pos=0;types=[]
   while seen[3][1][pos]:
    size=seen[3][1][pos];types.append(seen[3][1][pos+1]);pos+=size+1
   assert types==[3,255],types
  assert bytes(cpu.mem_read(0x208760,0xe4))==before and cpu.mem_read(0x20eadc,1)==b'\0'
  results.append({'case':'restore_native_failure' if fail else 'restore_native_current_model','failure_position':fail,'passed':True})
 cpu,seen,call=setup(patch=False);assert call('runtime_name_restore')==0
 results.append({'case':'missing_constructor_hooks_refuses_success','passed':True})
 for name in ['runtime_name_apply','runtime_name_restore']:
  cpu,seen,call=setup(ready=False);cpu.mem_write(0x202000,b'PWNRing\0');assert call(name,0x202000)==0 and not seen
  results.append({'case':'provider_not_ready','port':name,'passed':True})
 assert hashlib.sha256(stock.ORIGINAL.read_bytes()).hexdigest()==PIN
 return {'original_sha256':PIN,'cases':results,'source_ports':['runtime_name_apply','runtime_name_restore'],'required_hooks':{hex(k):{'original_bytes':v[0],'replacement':v[1]} for k,v in HOOKS.items()},'private_address':'20eadc','private_bytes':74,'uart_reservation_bytes':8,'completion_scope':'Actual stock setters return synchronous local parameter-store status; no on-air acknowledgment','actual_constructor_and_setter_wrappers_executed':True,'actual_private_provider_executed':final,'substitutions':['ROM4926 GAP parameter-store result and own MAC','ROM memset/memcpy/strlen','snprintf standard formatting with asserted actual format/arguments','log'],'persistent_configuration_unchanged':True,'hardware_tested':False,'flash_ready':False}
