"""Actual compiled ports and pinned stock wrappers; dispatcher4926 substituted."""
import hashlib,io,struct,sys
from elftools.elf.elffile import ELFFile
from unicorn import UC_HOOK_CODE
from unicorn.arm_const import UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_R2,UC_ARM_REG_R3,UC_ARM_REG_SP,UC_ARM_REG_LR,UC_ARM_REG_PC,UC_ARM_REG_R4,UC_ARM_REG_R5,UC_ARM_REG_R6,UC_ARM_REG_R7,UC_ARM_REG_R8,UC_ARM_REG_R9,UC_ARM_REG_R10,UC_ARM_REG_R11
PINNED='2d0f480efde36a17bdd1896020fff2a4f2b3105da72077b1d0b9664a29aaf1c2'
def check_security(run,linker,objects,temp,root,definitions=()):
 sys.path.insert(0,str(root/'analysis/r11c-1304-stock/platform-port'))
 import check_stock_ports as stock
 raw=stock.ORIGINAL.read_bytes();assert hashlib.sha256(raw).hexdigest()==PINNED;stock.validate(raw);ram,overlay,_=stock.initialize(raw)
 image=temp/'security-abi-test.elf';run([linker,'-Ttext=0x850000','--entry=sec_hal_get_level',*definitions,*objects,'-o',image])
 elf=ELFFile(io.BytesIO(image.read_bytes()));symbols={s.name:int(s['st_value']) for s in elf.get_section_by_name('.symtab').iter_symbols()}
 cpu=stock.setup(raw,ram,overlay);cpu.mem_map(0x850000,0x30000)
 for s in elf.iter_sections():
  if int(s['sh_flags'])&2 and s['sh_type']!='SHT_NOBITS' and int(s['sh_size']):cpu.mem_write(int(s['sh_addr']),s.data())
 regs=[UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_R2,UC_ARM_REG_R3];saved=[UC_ARM_REG_R4,UC_ARM_REG_R5,UC_ARM_REG_R6,UC_ARM_REG_R7,UC_ARM_REG_R8,UC_ARM_REG_R9,UC_ARM_REG_R10,UC_ARM_REG_R11]
 status=0;level=7;width=1;peer=bytes([1,2,3,4,5,0x40,1]);identity=bytes([6,7,8,9,10,0xc0,1]);raw_ok=resolve_ok=True;damage=swap=False;raw_calls=0;calls=[];cases=0
 def returned():cpu.reg_write(UC_ARM_REG_PC,cpu.reg_read(UC_ARM_REG_LR))
 def hook(emu,address,size,ignored):
  nonlocal raw_calls
  if address==0x4926:
   api,a,b,c=[emu.reg_read(r) for r in regs];fifth=struct.unpack('<I',bytes(emu.mem_read(emu.reg_read(UC_ARM_REG_SP),4)))[0];calls.append([api,a,b,c])
   if api in (0x102,0x3600):
    assert a in (0x202,0x203,0x204,0x205,0x212,0x213,0x214) and b in (1,2);assert bytes(emu.mem_read(c,b)) in (b'\0',b'\1',b'\3',b'\1\0');output=fifth;result=status
   elif api==0x3610:
    assert a==3 and b%4==0 and b!=0x202000;emu.mem_write(b,level.to_bytes(width,'little'));output=c;result=status
   elif api==0x3502:
    assert a==3 and c%4==0 and c!=0x202006;current=bytearray(peer)
    if swap and raw_calls:current[0]^=1
    raw_calls+=1
    if raw_ok:emu.mem_write(b,bytes(current[:6]));emu.mem_write(c,bytes(current[6:]))
    if damage:emu.mem_write(b+6,b'\0')
    output=fifth;result=int(raw_ok)
   elif api==0x370c:
    assert bytes(emu.mem_read(a,6))==peer[:6] and c%4==0 and c!=0x202006
    if resolve_ok:emu.mem_write(b,identity[:6]);emu.mem_write(c,int(identity[6]).to_bytes(width,'little'))
    output=fifth;result=int(resolve_ok)
   elif api in (0x3607,0x3605,0x3608,0x3606):assert a==3 and b in (1,2);output=c;result=status
   elif api==0x3604:assert [a,b,c]==[3,0,2];output=fifth;result=status
   elif api==0x3602:assert a==3;output=b;result=status
   else:raise AssertionError(hex(api))
   emu.mem_write(output,bytes([result]));returned()
  elif address==0x3f848:
   a,b,c=[emu.reg_read(r) for r in regs[:3]];assert c<=32;emu.mem_write(a,bytes(emu.mem_read(b,c)));returned()
  elif address<0x40000 and address!=0x1000:raise AssertionError(hex(address))
 cpu.hook_add(UC_HOOK_CODE,hook)
 def call(name,*args):
  nonlocal cases
  for r,v in zip(regs,args):cpu.reg_write(r,v)
  for i,r in enumerate(saved):cpu.reg_write(r,0xa5000000+i)
  cpu.reg_write(UC_ARM_REG_SP,0x203000);cpu.reg_write(UC_ARM_REG_LR,0x1001);cpu.mem_write(0x202c00,b'\x5a'*32)
  cpu.emu_start(symbols[name]|1,0x1000,count=20000)
  assert cpu.reg_read(UC_ARM_REG_PC)==0x1000 and cpu.reg_read(UC_ARM_REG_SP)==0x203000
  assert all(cpu.reg_read(r)==0xa5000000+i for i,r in enumerate(saved)) and bytes(cpu.mem_read(0x202c00,32))==b'\x5a'*32
  cases+=1;return cpu.reg_read(UC_ARM_REG_R0)
 def clear():cpu.mem_write(0x201ffc,b'\x5a'*4+b'\xa5'*7+b'\x5a'*4)
 def intact():assert bytes(cpu.mem_read(0x201ffc,4))==b'\x5a'*4 and bytes(cpu.mem_read(0x202007,4))==b'\x5a'*4
 for width in (1,4):
  status=0
  for level in (0,4,5,7,8):
   clear();assert call('sec_hal_get_level',3,0x202000)==0 and cpu.mem_read(0x202000,1)==bytes([level]);intact()
  for level,status in [(6,0),(0,3)]:
   clear();assert call('sec_hal_get_level',3,0x202000)==255 and cpu.mem_read(0x202000,7)==b'\xa5'*7;intact()
 status=0;level=7;width=1
 for t,last,normal in [(0,0x40,0),(1,0xc0,1),(2,0x40,0),(3,0xc0,1),(1,0x40,1)]:
  peer=bytes([1,2,3,4,5,last,t]);raw_calls=0;clear();assert call('sec_hal_resolved_identity',3,0x202000)==1
  assert bytes(cpu.mem_read(0x202000,7))==(identity if t==1 and last==0x40 else peer[:6]+bytes([normal]));intact()
 for t,last in [(1,0),(1,0x80),(3,0x40),(255,0x40)]:
  peer=bytes([1,2,3,4,5,last,t]);clear();assert call('sec_hal_resolved_identity',3,0x202000)==0 and cpu.mem_read(0x202000,7)==b'\xa5'*7;intact()
 peer=bytes([1,2,3,4,5,0x40,1])
 for width in (1,4):clear();raw_calls=0;assert call('sec_hal_resolved_identity',3,0x202000)==1
 for mode in ('raw_fail','raw_canary','resolve_fail','invalid_identity','identity_nonstatic','context_swap'):
  raw_ok=mode!='raw_fail';damage=mode=='raw_canary';resolve_ok=mode!='resolve_fail';swap=mode=='context_swap';raw_calls=0
  identity=bytes([6,7,8,9,10,0x40 if mode=='identity_nonstatic' else 0xc0,255 if mode=='invalid_identity' else 1]);clear()
  assert call('sec_hal_resolved_identity',3,0x202000)==0 and cpu.mem_read(0x202000,7)==b'\xa5'*7;intact()
 raw_ok=resolve_ok=True;damage=swap=False
 for fn,param,value in [('sec_hal_gap_set',0x202,b'\0'),('sec_hal_gap_set',0x202,b'\1'),('sec_hal_gap_set',0x203,b'\1\0'),('sec_hal_gap_set',0x204,b'\3'),('sec_hal_gap_set',0x205,b'\0'),('sec_hal_bond_set',0x212,b'\0'),('sec_hal_bond_set',0x213,b'\0'),('sec_hal_bond_set',0x214,b'\1\0')]:
  cpu.mem_write(0x202100,value)
  for status in (0,7):assert call(fn,param,len(value),0x202100)==status
 status=0
 for fn,param,value in [('sec_hal_gap_set',0x203,b'\x09\0'),('sec_hal_gap_set',0x204,b'\0'),('sec_hal_bond_set',0x213,b'\1'),('sec_hal_bond_set',0x214,b'\x09\0')]:
  cpu.mem_write(0x202100,value);before=len(calls);assert call(fn,param,len(value),0x202100)==255 and len(calls)==before
 for event,selector in [(6,0x3607),(7,0x3604),(8,0x3605),(9,0x3608),(10,0x3606)]:
  for cause in (1,2):
   assert call('sec_hal_pair_reply',3,event,cause)==0 and calls[-1][0]==selector
   if event!=7:assert calls[-1][2]==(cause if event==10 else 2)
 for status in (0,4,7):assert call('sec_port_authenticate',3)==int(status==0)
 before=len(calls);assert call('sec_hal_pair_reply',255,10,1)==255 and call('sec_hal_get_level',255,0x202000)==255 and call('sec_port_authenticate',255)==0 and len(calls)==before
 assert hashlib.sha256(stock.ORIGINAL.read_bytes()).hexdigest()==PINNED
 return {'cases':cases,'original_sha256':PINNED,'actual_compiled_and_stock_wrapper_execution':True,'dispatcher':'4926 substituted; native35-case evidence separate','staged_outputs_redzones_verified':True,'identity_context_race_rejected':True,'same_tuple_reconnect_generation_proven':False,'no_display_flags1_and_reject_only_numeric_verified':True,'authenticate_status0_means_wait_only':True,'controller_completion_or_thread_proven':False,'hardware_activated':False}
