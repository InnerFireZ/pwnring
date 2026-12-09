"""Native seeded CRC and final target profile validation versus the portable object."""
import hashlib,io,random,struct,sys
from elftools.elf.elffile import ELFFile
from unicorn.arm_const import UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_R2,UC_ARM_REG_R3,UC_ARM_REG_SP,UC_ARM_REG_LR,UC_ARM_REG_PC,UC_ARM_REG_R4,UC_ARM_REG_R5,UC_ARM_REG_R6,UC_ARM_REG_R7,UC_ARM_REG_R8,UC_ARM_REG_R9,UC_ARM_REG_R10,UC_ARM_REG_R11

PIN='2d0f480efde36a17bdd1896020fff2a4f2b3105da72077b1d0b9664a29aaf1c2'
REGS=[UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_R2,UC_ARM_REG_R3]
SAVED=[UC_ARM_REG_R4,UC_ARM_REG_R5,UC_ARM_REG_R6,UC_ARM_REG_R7,UC_ARM_REG_R8,UC_ARM_REG_R9,UC_ARM_REG_R10,UC_ARM_REG_R11]

def crc16(data,seed=0xffff):
 for byte in data:
  seed^=byte
  for bit in range(8):seed=(seed>>1)^((seed&1)*0xa001)
 return seed

def profile(count=1):
 data=bytearray(40+count*3);data[:8]=b'OHID\x01\x02\x01\x03';data[8:11]=b'KEY'
 struct.pack_into('<HI',data,32,count*3,count*80)
 for i in range(count):data[40+i*3:43+i*3]=bytes([1,0,4])
 fix(data);return data

def fix(data):struct.pack_into('<H',data,38,crc16(data[:38]+data[40:]))

def check_crc(run,linker,objects,portable,temp,root,definitions=()):
 sys.path.insert(0,str(root/'analysis/r11c-1304-stock/platform-port'))
 import check_stock_ports as stock
 raw=stock.ORIGINAL.read_bytes();assert hashlib.sha256(raw).hexdigest()==PIN;stock.validate(raw);ram,boot,_=stock.initialize(raw)
 seed,table=struct.unpack_from('<II',raw,0x82e4f0-0x825fb0)
 assert seed==0xffff and table==0x8450e8
 assert struct.unpack_from('<256H',raw,table-0x825fb0)==tuple(crc16(bytes([i]),0) for i in range(256))
 image=temp/'selected-crc-test.elf'
 run([linker,'-Ttext=0x850000','--entry=orbit_hid_valid',*definitions,*objects,'-o',image])
 baseline=temp/'portable-crc-test.elf'
 run([linker,'-Ttext=0x880000','--gc-sections','--entry=orbit_hid_valid',portable,root/'analysis/r11c-1304-stock/runtime-port/build/division.o','-o',baseline])
 cpu=stock.setup(raw,ram,boot);cpu.mem_map(0x850000,0x50000);entries=[]
 for path in [image,baseline]:
  elf=ELFFile(io.BytesIO(path.read_bytes()))
  entries.append(next(int(s['st_value']) for s in elf.get_section_by_name('.symtab').iter_symbols() if s.name=='orbit_hid_valid'))
  for section in elf.iter_sections():
   if int(section['sh_flags'])&2 and section['sh_type']!='SHT_NOBITS' and int(section['sh_size']):cpu.mem_write(int(section['sh_addr']),section.data())
 def call(entry,*args):
  for register,value in zip(REGS,args):cpu.reg_write(register,value)
  for i,register in enumerate(SAVED):cpu.reg_write(register,0xa5000000+i)
  cpu.mem_write(0x202d00,b'\x5a'*32);cpu.reg_write(UC_ARM_REG_SP,0x203000);cpu.reg_write(UC_ARM_REG_LR,0x1001)
  cpu.emu_start(entry|1,0x1000,count=500000)
  assert cpu.reg_read(UC_ARM_REG_PC)==0x1000 and cpu.reg_read(UC_ARM_REG_SP)==0x203000
  assert [cpu.reg_read(r) for r in SAVED]==[0xa5000000+i for i in range(8)]
  assert bytes(cpu.mem_read(0x202d00,32))==b'\x5a'*32
  return cpu.reg_read(UC_ARM_REG_R0)
 abi=0;rng=random.Random(0x50574e31)
 for seed in [0,1,0x1234,0x8000,0xffff]:
  for size in [0,1,2,3,16,38,40,255,256,1576]:
   data=bytes(rng.getrandbits(8) for i in range(size));cpu.mem_write(0x201ffc,b'LEFT'+data+b'RIGHT')
   before=bytes(cpu.mem_read(0x201ffc,size+9));pointer=0x202000 if size else 0
   assert call(0x82e4d2,seed,pointer,size)==crc16(data,seed)
   assert bytes(cpu.mem_read(0x201ffc,size+9))==before;abi+=1
 cases=[]
 def compare(name,data,size=None,pointer=0x202001):
  size=len(data) if size is None else size
  if pointer:cpu.mem_write(pointer-4,b'LEFT'+bytes(data)+b'RIGHT')
  before=bytes(cpu.mem_read(pointer-4,len(data)+9)) if pointer else None
  expected=call(entries[1],pointer,size);actual=call(entries[0],pointer,size)
  assert actual==expected,(name,actual,expected)
  if pointer:assert bytes(cpu.mem_read(pointer-4,len(data)+9))==before
  cases.append({'name':name,'bytes':size,'accepted':bool(actual),'passed':True})
 compare('valid_one_key',profile());compare('valid512_keys',profile(512))
 valid=profile(6);valid[7]=10;valid[8:32]=b'ORBIT_KEYS'+bytes(14)
 valid[40:]=bytes([1,2,4,1,0,4,1,2,30,1,1,15,2,244,1,1,0,40])
 struct.pack_into('<I',valid,34,900);fix(valid);compare('golden_java_modifiers_and_delay',valid)
 for size in range(len(valid)):
  compare('truncated_'+str(size),valid,size)
 for byte in range(len(valid)):
  for bit in range(8):
   bad=bytearray(valid);bad[byte]^=1<<bit;compare('bitflip_'+str(byte)+'_'+str(bit),bad)
 for index,value in [(0,0),(4,2),(5,0),(5,4),(6,0),(7,0),(7,24),(8,32),(10,32),(11,1),(40,0),(41,16),(42,3),(42,83)]:
  bad=profile();bad[index]=value;fix(bad);compare('invalid_field_'+str(index)+'_'+str(value),bad)
 bad=profile();bad[40:43]=bytes([2,1,0]);struct.pack_into('<I',bad,34,1);fix(bad);compare('delay_without_key',bad)
 compare('null',b'',43,0);compare('over_capacity',profile(512),1577)
 assert all(case['accepted'] for case in cases[:3])
 assert all(not case['accepted'] for case in cases[3:])
 assert hashlib.sha256(stock.ORIGINAL.read_bytes()).hexdigest()==PIN
 return {'original_sha256':PIN,'native_entry':'82e4d2','native_table':'8450e8','table_entries_verified':256,
         'native_abi_cases':abi,'profile_comparison_cases':len(cases),'profiles':cases,
         'portable_object_sha256':hashlib.sha256(portable.read_bytes()).hexdigest(),
         'zero_length_seed_preserved':True,'max_profile_bytes':1576,'stored_crc_bytes38_39_excluded':True,
         'actual_native_body_executed_without_substitution':True,'sp_registers_and_input_redzones_preserved':True,
         'hardware_tested':False,'flash_ready':False}
