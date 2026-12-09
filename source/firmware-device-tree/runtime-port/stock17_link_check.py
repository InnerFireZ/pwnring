"""Compiled APP getters against exact stock17 ready/CONNECT/disconnect instructions."""
import hashlib,io,struct,sys
from elftools.elf.elffile import ELFFile
from unicorn import UC_HOOK_CODE,UC_HOOK_MEM_WRITE
from unicorn.arm_const import UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_R2,UC_ARM_REG_R3,UC_ARM_REG_SP,UC_ARM_REG_LR,UC_ARM_REG_PC

PIN='2d0f480efde36a17bdd1896020fff2a4f2b3105da72077b1d0b9664a29aaf1c2'
REGS=[UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_R2,UC_ARM_REG_R3]

def check_link(run,linker,objects,temp,root,definitions=()):
 sys.path.insert(0,str(root/'analysis/r11c-1304-stock/platform-port'))
 import check_stock_ports as stock
 raw=stock.ORIGINAL.read_bytes();assert hashlib.sha256(raw).hexdigest()==PIN;stock.validate(raw);ram,boot,_=stock.initialize(raw)
 assert struct.unpack_from('<I',raw,0x82d3e4-0x825fb0)[0]==0x209bcc
 image=temp/'link-abi-test.elf';run([linker,'-Ttext=0x850000','--entry=runtime_link',*definitions,*objects,'-o',image])
 elf=ELFFile(io.BytesIO(image.read_bytes()));symbols={s.name:int(s['st_value']) for s in elf.get_section_by_name('.symtab').iter_symbols()}
 code=[(int(s['sh_addr']),s.data()) for s in elf.iter_sections() if int(s['sh_flags'])&2 and s['sh_type']!='SHT_NOBITS' and int(s['sh_size'])]
 def setup():
  cpu=stock.setup(raw,ram,boot);cpu.mem_map(0x850000,0x30000)
  for address,data in code:cpu.mem_write(address,data)
  return cpu
 def call(cpu,entry,*args):
  cpu.reg_write(UC_ARM_REG_LR,0x1001);stock.call(cpu,entry,*args)
  assert cpu.reg_read(UC_ARM_REG_SP)==0x203000
  return cpu.reg_read(UC_ARM_REG_R0)
 def returned(cpu,value=0):cpu.reg_write(UC_ARM_REG_R0,value);cpu.reg_write(UC_ARM_REG_PC,cpu.reg_read(UC_ARM_REG_LR))
 cpu=setup()
 for value in range(256):
  cpu.mem_write(0x209bdd,bytes([value,(value*17)&255]));before=bytes(cpu.mem_read(0x209bd9,12))
  assert call(cpu,symbols['runtime_link'])==value
  assert call(cpu,symbols['runtime_connection'])==(value*17)&255
  assert call(cpu,0x82d322)==int(value==2)
  assert bytes(cpu.mem_read(0x209bd9,12))==before
 disconnect=[]
 assert struct.unpack_from('<I',raw,0x83c618-0x825fb0)[0]+5==0x3506
 for connection in [0,254,255,256]:
  for status in [0,255]:
   cpu=setup();seen=[];before=bytes(cpu.mem_read(0x209bd9,12))
   def request(c,address,size,user):
    if address==0x4926:
     selector,conn,out=[c.reg_read(r) for r in REGS[:3]];assert selector==0x3506 and conn==connection
     c.mem_write(out,bytes([status]));seen.append(conn);returned(c)
    elif address<0x40000 and address!=0x1000:raise AssertionError(hex(address))
   cpu.hook_add(UC_HOOK_CODE,request);call(cpu,symbols['runtime_disconnect'],connection)
   assert seen==([connection] if connection<255 else [])
   assert bytes(cpu.mem_read(0x209bd9,12))==before
   disconnect.append({'connection':connection,'native_request_status':status,'request_count':len(seen),'passed':True})
 results=[]
 # Execute the actual APP handler; downstream behavior is explicitly substituted.
 external={0x5aa8,0x5dde,0x83c414,0x83c44a,0x82d3a6,0x82cbfe,0x83c358,
           0x82f6e0,0x826b8a,0x82f77c,0x82e044,0x82f466,0x82e35c,
           0x82d3c2,0x82f77a,0x82f44c,0x8276a0,0x83a9c8}
 for state in [0,1,2,255]:
  cpu=setup();cpu.mem_write(0x209bcc,bytes(32));cpu.mem_write(0x209bdd,bytes([2,7]));cpu.mem_write(0x209bc0,bytes(4))
  writes=[];calls=[];query_states=[]
  def write(c,access,address,size,value,user):
   if address in [0x209bdd,0x209bde]:writes.append([hex(address),value&255])
  def hook(c,address,size,user):
   if address in external:
    args=[c.reg_read(r) for r in REGS];calls.append(hex(address))
    if address==0x83c414:
     query_states.append(list(c.mem_read(0x209bdd,2)));c.mem_write(args[1],b'\x06\x00')
    elif address==0x83c44a:
     c.mem_write(args[1],bytes([1,2,3,4,5,6]));c.mem_write(args[2],b'\x00')
    returned(c)
   elif address<0x40000 and address!=0x1000:raise AssertionError(hex(address))
  cpu.hook_add(UC_HOOK_CODE,hook);cpu.hook_add(UC_HOOK_MEM_WRITE,write)
  call(cpu,0x82cc4e,3,state,0)
  expected=[0,7] if state==0 else [2,3] if state==2 else [2,7]
  assert list(cpu.mem_read(0x209bdd,2))==expected
  assert call(cpu,symbols['runtime_link'])==expected[0] and call(cpu,symbols['runtime_connection'])==expected[1]
  assert call(cpu,0x82d322)==int(expected[0]==2)
  assert list(cpu.mem_read(0x209bc2,1))==[state]
  assert writes==([['0x209bdd',0]] if state==0 else [['0x209bdd',2],['0x209bde',3]] if state==2 else [])
  assert query_states==([[2,7]]*3 if state==2 else [])
  results.append({'state':state,'field_writes_in_order':writes,'connection_query_intermediate_app_state':query_states,
                  'app_state_and_id_after':expected,'modeled_calls':calls,'passed':True})
 assert hashlib.sha256(stock.ORIGINAL.read_bytes()).hexdigest()==PIN
 return {'original_sha256':PIN,'getter_byte_pairs':256,'native_app_transition_cases':results,
         'source_ports':['runtime_connection','runtime_link','runtime_disconnect'],'native_ready_entry':'82d322',
         'disconnect_request_cases':disconnect,'disconnect_native_entry':'83c4a6','disconnect_completion_proven':False,
         'app_state_source':'209bdd','app_connection_source':'209bde',
         'connect_state_before_id_proven':True,'disconnect_ready_clear_proven':True,
         'substitutions':['downstream APP actions/logging','controller parameter/peer query values'],
         'source_epoch_or_current_unit_rom_proven':False,'hardware_activated':False,'flash_ready':False}
