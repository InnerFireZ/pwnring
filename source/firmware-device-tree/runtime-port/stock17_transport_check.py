"""Synthetic table boundary, compiled wrappers and original native callbacks."""
import hashlib,io,struct,sys
from elftools.elf.elffile import ELFFile
from unicorn import UC_HOOK_CODE
from unicorn.arm_const import UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_R2,UC_ARM_REG_R3,UC_ARM_REG_SP,UC_ARM_REG_LR,UC_ARM_REG_PC,UC_ARM_REG_R4,UC_ARM_REG_R5,UC_ARM_REG_R6,UC_ARM_REG_R7,UC_ARM_REG_R8,UC_ARM_REG_R9,UC_ARM_REG_R10,UC_ARM_REG_R11
PINNED='2d0f480efde36a17bdd1896020fff2a4f2b3105da72077b1d0b9664a29aaf1c2'
def check_transport(run,linker,objects,temp,root,definitions=()):
 sys.path.insert(0,str(root/'analysis/r11c-1304-stock/platform-port'))
 import check_stock_ports as stock
 raw=stock.ORIGINAL.read_bytes();assert hashlib.sha256(raw).hexdigest()==PINNED;stock.validate(raw);ram,boot,_=stock.initialize(raw)
 image=temp/'transport-abi-test.elf';run([linker,'-Ttext=0x850000','--entry=runtime_stock_uart',*definitions,*objects,'-o',image])
 elf=ELFFile(io.BytesIO(image.read_bytes()));symbols={s.name:int(s['st_value']) for s in elf.get_section_by_name('.symtab').iter_symbols()}
 code=[(int(s['sh_addr']),s.data()) for s in elf.iter_sections() if int(s['sh_flags'])&2 and s['sh_type']!='SHT_NOBITS' and int(s['sh_size'])]
 regs=[UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_R2,UC_ARM_REG_R3];saved=[UC_ARM_REG_R4,UC_ARM_REG_R5,UC_ARM_REG_R6,UC_ARM_REG_R7,UC_ARM_REG_R8,UC_ARM_REG_R9,UC_ARM_REG_R10,UC_ARM_REG_R11];results=[]
 for name,entry,table,handler in [('runtime_stock_uart',0x82dc06,0x844fd8,0x82bd02),('runtime_stock_ota',0x82daee,0x844f14,0x82e376)]:
  assert struct.unpack_from('<I',raw,table-0x825fb0)[0]==entry|1
  for attr,length,pointer in [(2,16,0x202000),(2,244,0x202000),(2,256,0x202000),(7,16,0x202000),(9,16,0x202000),(2,0,0)]:
   cpu=stock.setup(raw,ram,boot);cpu.mem_map(0x850000,0x30000)
   for address,data in code:cpu.mem_write(address,data)
   cpu.mem_write(table,struct.pack('<I',symbols[name]));cpu.mem_write(0x202000,bytes(range(256)));cpu.mem_write(0x202400,b'POST');before=bytes(cpu.mem_read(0x201ffc,264));seen=[];called=[]
   for i,r in enumerate(saved):cpu.reg_write(r,0xa5000000+i)
   cpu.mem_write(0x202c00,b'\x5a'*32);cpu.mem_write(0x203000,struct.pack('<III',length,pointer,0x202400));stack=bytes(cpu.mem_read(0x203000,12))
   def returned(value=None):
    if value is not None:cpu.reg_write(UC_ARM_REG_R0,value)
    cpu.reg_write(UC_ARM_REG_PC,cpu.reg_read(UC_ARM_REG_LR))
   def hook(c,address,size,ignored):
    if address==entry:
     called.append(1);assert [c.reg_read(r) for r in regs]==[3,0x37,attr,2]
     assert struct.unpack('<III',bytes(c.mem_read(c.reg_read(UC_ARM_REG_SP),12)))==(length,pointer,0x202400)
    elif address==handler:seen.append([c.reg_read(r) for r in regs[:2]]);returned(0xdeadbeef)
    elif address==0x5aa8:returned()
    elif address<0x40000 and address!=0x1000:raise AssertionError(hex(address))
   cpu.hook_add(UC_HOOK_CODE,hook)
   for r,value in zip(regs,[3,0x37,attr,2]):cpu.reg_write(r,value)
   cpu.reg_write(UC_ARM_REG_SP,0x203000);cpu.reg_write(UC_ARM_REG_LR,0x1001)
   cpu.emu_start(struct.unpack('<I',bytes(cpu.mem_read(table,4)))[0],0x1000,count=10000)
   assert cpu.reg_read(UC_ARM_REG_PC)==0x1000 and cpu.reg_read(UC_ARM_REG_SP)==0x203000
   assert all(cpu.reg_read(r)==0xa5000000+i for i,r in enumerate(saved)) and bytes(cpu.mem_read(0x202c00,32))==b'\x5a'*32
   expected=0x40d if not pointer else (0x40a if attr not in (2,7) else 0)
   assert cpu.reg_read(UC_ARM_REG_R0)==expected and called==[1]
   n=length if name=='runtime_stock_uart' else length&255;assert seen==([[pointer,n]] if pointer and attr==2 else [])
   assert bytes(cpu.mem_read(0x201ffc,264))==before and bytes(cpu.mem_read(0x202400,4))==b'POST' and bytes(cpu.mem_read(0x203000,12))==stack
   for original in (0x82dc06,0x82daee):assert bytes(cpu.mem_read(original,16))==raw[original-0x825fb0:original-0x825fb0+16]
   results.append({'source':name,'attribute':attr,'length':length,'original_callback_entered_once':True,'passed':True})
 assert hashlib.sha256(stock.ORIGINAL.read_bytes()).hexdigest()==PINNED
 return {'cases':results,'original_sha256':PINNED,'callback_tables_proven':True,'shared_entries_unmodified':True,'native_parser_handlers_substituted':True,'actual_registration_activation_owned':False,'updater_recovery_proven':False,'hardware_activated':False}
