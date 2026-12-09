"""Final compiled submission wrapper only; SDK result modeled, no completion claim."""
import io,struct
from elftools.elf.elffile import ELFFile
from unicorn import Uc,UC_ARCH_ARM,UC_MODE_THUMB,UC_MODE_MCLASS,UC_HOOK_CODE
from unicorn.arm_const import *

def check_pairable(run,linker,objects,temp):
 script=temp/'pairable-final.ld';image=temp/'pairable-final.elf'
 script.write_text('SECTIONS { .text 0x850000 : { *(.text*) } .rodata : { *(.rodata*) } .bss.pwn_event_queue 0x20e87c (NOLOAD) : { *(.bss.pwn_event_queue) } }')
 run([linker,'-T',script,'--entry=sec_port_apply_pairable',*objects,'-o',image])
 elf=ELFFile(io.BytesIO(image.read_bytes()));entry=int(elf.get_section_by_name('.symtab').get_symbol_by_name('sec_port_apply_pairable')[0]['st_value'])
 cases=[];saved=[UC_ARM_REG_R4,UC_ARM_REG_R5,UC_ARM_REG_R6,UC_ARM_REG_R7,UC_ARM_REG_R8,UC_ARM_REG_R9,UC_ARM_REG_R10,UC_ARM_REG_R11]
 for token,status in [(0,0),(1,0),(2,0),(0xffffffff,0),(42,1),(42,2),(42,255),(42,256),(42,0xffffffff)]:
  cpu=Uc(UC_ARCH_ARM,UC_MODE_THUMB|UC_MODE_MCLASS);cpu.mem_map(0x200000,0x20000);cpu.mem_map(0x820000,0x40000);cpu.mem_map(0,0x2000)
  for section in elf.iter_sections():
   if section['sh_flags']&2 and section['sh_type']!='SHT_NOBITS' and section['sh_size']:cpu.mem_write(section['sh_addr'],section.data())
  seen=[]
  def hook(c,address,size,user):
   if address==0x83be68:
    assert c.reg_read(UC_ARM_REG_SP)%8==0;seen.append(address);c.reg_write(UC_ARM_REG_R0,status);c.reg_write(UC_ARM_REG_PC,c.reg_read(UC_ARM_REG_LR))
  cpu.hook_add(UC_HOOK_CODE,hook);cpu.reg_write(UC_ARM_REG_SP,0x203000);cpu.reg_write(UC_ARM_REG_LR,0x1001);cpu.reg_write(UC_ARM_REG_R0,token)
  for i,r in enumerate(saved):cpu.reg_write(r,0xa5000000+i)
  cpu.mem_write(0x202e00,b'\xa5'*32);cpu.emu_start(entry|1,0x1000,count=1000)
  result=cpu.reg_read(UC_ARM_REG_R0);assert result==(2 if token and status==0 else 0)
  assert len(seen)==bool(token) and cpu.reg_read(UC_ARM_REG_PC)==0x1000 and cpu.reg_read(UC_ARM_REG_SP)==0x203000
  assert [cpu.reg_read(r) for r in saved]==[0xa5000000+i for i in range(8)] and bytes(cpu.mem_read(0x202e00,32))==b'\xa5'*32
  cases.append({'token':token,'modeled_sdk_status':status,'result':result,'submission_calls':len(seen),'passed':True})
 return {'cases':cases,'sdk_body_executed':False,'submission_address':'83be69','completion_or_applied_event_generated':False,'flash_ready':False}
