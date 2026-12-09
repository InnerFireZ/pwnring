#!/usr/bin/env python3
"""Pure placement state machine: host sanitizers and exact compiled M0 execution."""
from pathlib import Path
import hashlib,io,json,re,shutil,struct,subprocess,tempfile
from elftools.elf.elffile import ELFFile
from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB,CS_MODE_MCLASS
from unicorn import Uc,UC_ARCH_ARM,UC_MODE_THUMB,UC_MODE_MCLASS,UC_HOOK_CODE
from unicorn.arm_const import *
HERE=Path(__file__).resolve().parent;RUNTIME=HERE.parent;ROOT=RUNTIME.parents[2]
LLD=ROOT/'analysis/hid-project/tools/lld/usr/lib/llvm-21/bin/ld.lld'
PIN='64e090b50153fba75b661223cd2564c185d3a25eb7fe5c37b653edeb8898c02b'
NAMES=['pwn_placement_normal','pwn_placement_command','pwn_placement_prepare','pwn_placement_submitted']
def sha(path):return hashlib.sha256(path.read_bytes()).hexdigest()
def run(args):
 p=subprocess.run(list(map(str,args)),capture_output=True,text=True,timeout=60)
 if p.returncode:raise RuntimeError(p.stdout+p.stderr)
 return p.stdout.strip()
def audit(obj):
 e=ELFFile(io.BytesIO(obj.read_bytes()));symbols=list(e.get_section_by_name('.symtab').iter_symbols());count=0
 assert not [s.name for s in symbols if s.name and s['st_shndx']=='SHN_UNDEF']
 assert not any(s['sh_flags']&3==3 and s['sh_size'] for s in e.iter_sections())
 md=Cs(CS_ARCH_ARM,CS_MODE_THUMB|CS_MODE_MCLASS)
 for i,s in enumerate(e.iter_sections()):
  if not s['sh_flags']&4 or not s['sh_size']:continue
  marks=sorted({(v['st_value']&~1,v.name.split('.')[0]) for v in symbols if v['st_shndx']==i and re.match(r'^\$[td](?:\.|$)',v.name)})
  assert marks and marks[0]==(0,'$t')
  for j,(start,kind) in enumerate(marks):
   end=marks[j+1][0] if j+1<len(marks) else s['sh_size']
   if kind!='$t':continue
   instructions=list(md.disasm(s.data()[start:end],start));assert sum(x.size for x in instructions)==end-start
   assert all(x.size==2 or x.mnemonic=='bl' for x in instructions)
   assert all(not x.mnemonic.startswith('it') and x.mnemonic not in ('cbz','cbnz') for x in instructions);count+=len(instructions)
 attrs=run(['readelf','-A',obj]);assert 'Tag_CPU_arch: v6S-M' in attrs and 'Tag_THUMB_ISA_use: Thumb-1' in attrs
 return {'flash_bytes':sum(s['sh_size'] for s in e.iter_sections() if s['sh_flags']&2),'instructions':count,'writable_bytes':0,'undefined':[],'architecture':attrs}
def main():
 compiler=shutil.which('clang');assert compiler and LLD.is_file();canonical=RUNTIME/'build/r11c-runtime-production-prep-m0.o';assert sha(canonical)==PIN
 flags=[compiler,'--target=arm-none-eabi','-mcpu=cortex-m0plus','-mthumb','-mfloat-abi=soft','-mfpu=none','-std=c11','-Oz','-ffreestanding','-fno-builtin','-fno-stack-protector','-fno-jump-tables','-fno-unwind-tables','-fno-asynchronous-unwind-tables','-ffunction-sections','-fdata-sections','-Wall','-Wextra','-Werror']
 build=HERE/'build';build.mkdir(exist_ok=True);commands=[]
 def command(args):commands.append(list(map(str,args)));return run(args)
 with tempfile.TemporaryDirectory(prefix='pwn-placement-',dir='/tmp') as directory:
  t=Path(directory);host=t/'host'
  command([compiler,'-std=c11','-O1','-g','-Wall','-Wextra','-Werror','-fsanitize=address,undefined','-fno-omit-frame-pointer',HERE/'placement.c',HERE/'placement_test.c','-o',host]);host_result=command([host]);assert 'PASS:207' in host_result
  raw=t/'placement-unwind.o';obj=build/'placement-m0.o'
  command([*flags,'-c',HERE/'placement.c','-o',raw]);e=ELFFile(io.BytesIO(raw.read_bytes()))
  for s in e.iter_sections():
   if s.name.startswith('.ARM.exidx'):assert all(int.from_bytes(s.data()[i+4:i+8],'little')==1 for i in range(0,len(s.data()),8))
  command([LLD,'-r','--gc-sections',*[f'--undefined={n}' for n in NAMES],'-T',RUNTIME/'component.ld',raw,'-o',obj]);audited=audit(obj)
  (t/'assert.h').write_text('#define assert(x) ((x)?(void)0:pwn_assert_fail(__LINE__))\nvoid pwn_assert_fail(unsigned);\n')
  (t/'stdio.h').write_text('int printf(const char *,...);\n')
  (t/'string.h').write_text('#include <stddef.h>\nvoid *memset(void *,int,size_t);int memcmp(const void *,const void *,size_t);\n')
  harness=t/'harness.o';command([*flags,'-I',t,'-c',HERE/'placement_test.c','-o',harness])
  script=t/'test.ld';script.write_text('SECTIONS { .text 0x850000 : { *(.text*) } .rodata : { *(.rodata*) } .data 0x200100 : { *(.data*) } .bss : { *(.bss*) } /DISCARD/ : { *(.ARM.exidx*) *(.ARM.extab*) } }')
  elf_path=t/'test.elf';boundaries={'pwn_assert_fail':0x5001,'printf':0x5021,'memset':0x5041,'memcmp':0x5061,'__aeabi_memcpy4':0x5081,'__aeabi_memcpy':0x5081}
  command([LLD,'-T',script,'--entry=main',*[f'--defsym={n}={a}' for n,a in boundaries.items()],obj,harness,'-o',elf_path])
  elf=ELFFile(io.BytesIO(elf_path.read_bytes()));symbols={s.name:s['st_value'] for s in elf.get_section_by_name('.symtab').iter_symbols() if s.name};cpu=Uc(UC_ARCH_ARM,UC_MODE_THUMB|UC_MODE_MCLASS)
  cpu.mem_map(0,0x10000);cpu.mem_map(0x850000,0x10000);cpu.mem_map(0x200000,0x20000)
  for s in elf.iter_sections():
   if s['sh_flags']&2 and s['sh_type']!='SHT_NOBITS' and s['sh_size']:cpu.mem_write(s['sh_addr'],s.data())
  seen=[]
  def returned(value=0):cpu.reg_write(UC_ARM_REG_R0,value&0xffffffff);cpu.reg_write(UC_ARM_REG_PC,cpu.reg_read(UC_ARM_REG_LR))
  def hook(c,address,size,user):
   a,b,n=[c.reg_read(r) for r in (UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_R2)]
   if address==0x5000:raise AssertionError('Compiled assertion failed at source line '+str(a))
   if address in (0x5020,0x5040,0x5060,0x5080):
    seen.append(hex(address))
    if address==0x5020:assert c.reg_read(UC_ARM_REG_R1)==207;returned()
    elif address==0x5040:c.mem_write(a,bytes([b&255])*n);returned(a)
    elif address==0x5080:c.mem_write(a,bytes(c.mem_read(b,n)));returned(a)
    else:returned(0 if bytes(c.mem_read(a,n))==bytes(c.mem_read(b,n)) else 1)
   elif address<0x10000 and address!=0x1000:raise AssertionError(hex(address))
  cpu.hook_add(UC_HOOK_CODE,hook);cpu.reg_write(UC_ARM_REG_SP,0x203000);cpu.reg_write(UC_ARM_REG_LR,0x1001)
  cpu.emu_start(symbols['main']|1,0x1000,count=3000000);assert cpu.reg_read(UC_ARM_REG_PC)==0x1000 and cpu.reg_read(UC_ARM_REG_SP)==0x203000
  assert int.from_bytes(cpu.mem_read(symbols['checks'],4),'little')==207
  previous=json.loads((RUNTIME/'release-status.json').read_text())['production_preparation'];roots=previous['link_roots']+NAMES;stages=previous['required_staging_exports'];candidate=build/'placement-candidate-m0.o'
  command([LLD,'-r','--gc-sections',*[f'--undefined={n}' for n in roots+stages],'-T',RUNTIME/'component.ld',canonical,obj,'-o',candidate])
  e=ELFFile(io.BytesIO(candidate.read_bytes()));all_symbols=list(e.get_section_by_name('.symtab').iter_symbols());assert not [s.name for s in all_symbols if s.name and s['st_shndx']=='SHN_UNDEF'];assert set(roots+stages)<={s.name for s in all_symbols}
  flash=sum(s['sh_size'] for s in e.iter_sections() if s['sh_flags']&2 and s['sh_type']!='SHT_NOBITS')
  report={'host_sanitizers':host_result,'compiled_m0_checks':207,'compiled_standard_library_boundaries':sorted(set(seen)),'module':audited,'module_sha256':sha(obj),'candidate_sha256':sha(candidate),'candidate_path':str(candidate.relative_to(ROOT)),'roots':roots,'staging_exports':stages,'candidate_flash_bytes':flash,'new_flash_bytes':flash-13419,'caller_owned_state_bytes':36,'work_stack_bytes':28,'work_frame_offset':8,'no_target_storage_allocated':True,'source_sha256':{str(p.relative_to(ROOT)):sha(p) for p in [HERE/'placement.c',HERE/'placement.h',HERE/'placement_test.c',Path(__file__)]},'canonical_object_unchanged':sha(canonical)==PIN,'canonical_prepare_unchanged':True,'native_port_installed':False,'native_display_ownership_qualified':False,'physical_completion_claimed':False,'hardware_tested':False,'flash_ready':False}
 assert report['canonical_object_unchanged'];(HERE/'checks.json').write_text(json.dumps(report,indent=2)+'\n');(HERE/'commands.json').write_text(json.dumps(commands,indent=2)+'\n')
 print(json.dumps({k:report[k] for k in ['host_sanitizers','compiled_m0_checks','module','candidate_sha256','candidate_flash_bytes','new_flash_bytes','caller_owned_state_bytes','flash_ready']},indent=2))
if __name__=='__main__':main()
