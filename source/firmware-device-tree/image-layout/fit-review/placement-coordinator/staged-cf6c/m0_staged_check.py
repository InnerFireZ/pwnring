"""Execute staged core/bridge ordering in M0 with explicit C/peripheral fixtures."""
import io
from elftools.elf.elffile import ELFFile
from unicorn import Uc,UC_ARCH_ARM,UC_MODE_THUMB,UC_MODE_MCLASS,UC_HOOK_CODE
from unicorn.arm_const import *
def check_m0(command,flags,sources,t,core,bridge,h):
 (t/'assert.h').write_text('#define assert(x) ((x)?(void)0:pwn_assert_fail(__LINE__))\nvoid pwn_assert_fail(unsigned);\n')
 (t/'stdio.h').write_text('int printf(const char *,...);\n')
 (t/'string.h').write_text('#include <stddef.h>\nvoid *memset(void *,int,size_t);void *memcpy(void *,const void *,size_t);int memcmp(const void *,const void *,size_t);int strcmp(const char *,const char *);char *strcpy(char *,const char *);char *strncpy(char *,const char *,size_t);\n')
 objects=[];defs=['-DPWNRING_PLACEMENT_M0_FOCUSED','-DORBIT_LIBC_TEST','-DRUNTIME_TEST_FREQUENCY=1000','-DRUNTIME_WITH_QUEUE','-DRUNTIME_WITH_PRIVATE']
 for n,source in enumerate(sources+[h/'event_queue.c',h/'runtime_bridge.c',h/'private_store.c']):
  if source.name=='placement_bridge.c':objects.append(bridge);continue
  if source.name=='hid_runtime_staged.c':objects.append(core);continue
  out=t/('m0-'+str(n)+'.o');command([*flags,'-I',t,*defs,'-c',source,'-o',out]);objects.append(out)
 names=['pwn_assert_fail','printf','memset','memcpy','memcmp','strcmp','strcpy','strncpy','__aeabi_memcpy4','__aeabi_memcpy','__aeabi_uidiv','__aeabi_uidivmod','__aeabi_uldivmod','__aeabi_lmul'];addresses={n:0x5001+32*i for i,n in enumerate(names)}
 script=t/'m0.ld';script.write_text('SECTIONS { .text 0x850000 : { *(.text*) } .rodata : { *(.rodata*) } .data 0x200100 : { *(.data*) } .bss : { *(.bss*) } /DISCARD/ : { *(.ARM.exidx*) *(.ARM.extab*) } }')
 image=t/'m0.elf';linker=h.parents[2]/'analysis/hid-project/tools/lld/usr/lib/llvm-21/bin/ld.lld'
 command([linker,'--gc-sections','-T',script,'--entry=main',*[f'--defsym={n}={a}' for n,a in addresses.items()],*objects,'-o',image]);elf=ELFFile(io.BytesIO(image.read_bytes()));syms={s.name:s['st_value'] for s in elf.get_section_by_name('.symtab').iter_symbols() if s.name}
 cpu=Uc(UC_ARCH_ARM,UC_MODE_THUMB|UC_MODE_MCLASS);cpu.mem_map(0,0x10000);cpu.mem_map(0x850000,0x30000);cpu.mem_map(0x200000,0x20000)
 for s in elf.iter_sections():
  if s['sh_flags']&2 and s['sh_type']!='SHT_NOBITS' and s['sh_size']:cpu.mem_write(s['sh_addr'],s.data())
 seen=set();lookup={a&~1:n for n,a in addresses.items()}
 def string(pointer):return bytes(cpu.mem_read(pointer,4096)).split(b'\0',1)[0]
 def returned(value=0):cpu.reg_write(UC_ARM_REG_R0,value&0xffffffff);cpu.reg_write(UC_ARM_REG_PC,cpu.reg_read(UC_ARM_REG_LR))
 def hook(c,address,size,user):
  if address not in lookup:
   if address<0x10000 and address!=0x1000:raise AssertionError(hex(address))
   return
  name=lookup[address];seen.add(name);a,b,n,d=[c.reg_read(r) for r in (UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_R2,UC_ARM_REG_R3)]
  if name=='pwn_assert_fail':raise AssertionError('M0 assertion line'+str(a))
  if name=='printf':assert b==159;returned();return
  if name=='memset':c.mem_write(a,bytes([b&255])*n);returned(a)
  elif name in ('memcpy','__aeabi_memcpy','__aeabi_memcpy4'):c.mem_write(a,bytes(c.mem_read(b,n)));returned(a)
  elif name=='memcmp':returned(int(bytes(c.mem_read(a,n))!=bytes(c.mem_read(b,n))))
  elif name=='strcmp':returned(int(string(a)!=string(b)))
  elif name=='strcpy':c.mem_write(a,string(b)+b'\0');returned(a)
  elif name=='strncpy':v=string(b)[:n];c.mem_write(a,v+bytes(n-len(v)));returned(a)
  elif name in ('__aeabi_uidiv','__aeabi_uidivmod'):assert b;returned(a//b);c.reg_write(UC_ARM_REG_R1,a%b)
  elif name=='__aeabi_lmul':v=((a|(b<<32))*(n|(d<<32)))&0xffffffffffffffff;returned(v);c.reg_write(UC_ARM_REG_R1,v>>32)
  elif name=='__aeabi_uldivmod':num=a|(b<<32);den=n|(d<<32);assert den;q,r=divmod(num,den);returned(q);c.reg_write(UC_ARM_REG_R1,q>>32);c.reg_write(UC_ARM_REG_R2,r&0xffffffff);c.reg_write(UC_ARM_REG_R3,r>>32)
 cpu.hook_add(UC_HOOK_CODE,hook);cpu.reg_write(UC_ARM_REG_SP,0x203000);cpu.reg_write(UC_ARM_REG_LR,0x1001);cpu.emu_start(syms['main']|1,0x1000,count=10000000)
 assert cpu.reg_read(UC_ARM_REG_PC)==0x1000 and cpu.reg_read(UC_ARM_REG_SP)==0x203000
 checks=int.from_bytes(cpu.mem_read(syms['placement_checks'],4),'little');assert checks==159
 return {'checks':checks,'actual_staged_core_bridge_and_fixed_tail_executed':True,'declared_standard_library_boundaries':sorted(seen),'peripheral_model_submit_ports_compiled_from_fixture_only':True,'native_or_hardware_behavior_executed':False}
