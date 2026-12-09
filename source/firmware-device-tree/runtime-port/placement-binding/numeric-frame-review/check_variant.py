#!/usr/bin/env python3
"""Isolated payload-only variant; frozen test assertions remain unchanged."""
from pathlib import Path
import hashlib,io,json,subprocess,sys,tempfile,types
from elftools.elf.elffile import ELFFile
from unicorn import Uc,UC_ARCH_ARM,UC_MODE_THUMB,UC_MODE_MCLASS,UC_HOOK_CODE
from unicorn.arm_const import *
HERE=Path(__file__).resolve().parent;PURE=HERE.parent;STAGED=PURE/'integration';H=PURE.parent;ROOT=H.parents[2]
BRIDGE=STAGED/'size-review/remove_redundant_getter';LLD=ROOT/'analysis/hid-project/tools/lld/usr/lib/llvm-21/bin/ld.lld';EXPECTED=14425
sha=lambda p:hashlib.sha256(p.read_bytes()).hexdigest()
def run(args):
 r=subprocess.run(list(map(str,args)),capture_output=True,text=True,timeout=120)
 if r.returncode:raise RuntimeError(r.stdout+r.stderr)
 return r.stdout.strip()
def legacy(name,path,changes,values):
 source=path.read_text()
 for old,new in changes:
  assert old in source,old;source=source.replace(old,new)
 m=types.ModuleType(name);m.__file__=str(path);m.__dict__.update(values);exec(compile(source,str(path),'exec'),m.__dict__);m.main()
 return dict(checker_sha256=sha(path),substitutions=changes,changed_test_assertions=False)
def focused():
 c='/usr/bin/clang';commands=[]
 def command(args):commands.append(list(map(str,args)));return run(args)
 inc=['-I',H,'-I',ROOT/'firmware/mods'];sources=[HERE/'placement.c',HERE/'numeric_frame_test.c',H/'device.c']
 flags=[c,'--target=arm-none-eabi','-mcpu=cortex-m0plus','-mthumb','-mfloat-abi=soft','-mfpu=none','-std=c11','-Oz','-ffreestanding','-fno-builtin','-fno-stack-protector','-fno-jump-tables','-fno-unwind-tables','-fno-asynchronous-unwind-tables','-ffunction-sections','-fdata-sections','-Wall','-Wextra','-Werror']
 with tempfile.TemporaryDirectory(prefix='pwn-numeric-frame-',dir='/tmp') as d:
  t=Path(d);host=t/'host';command([c,'-std=c11','-O1','-g','-Wall','-Wextra','-Werror','-fsanitize=address,undefined','-fno-omit-frame-pointer','-ffunction-sections','-fdata-sections',*inc,*sources,'-Wl,--gc-sections','-o',host]);host_result=command([host]);assert f'PASS:{EXPECTED} checks' in host_result
  (t/'assert.h').write_text('#define assert(x) ((x)?(void)0:pwn_assert_fail(__LINE__))\nvoid pwn_assert_fail(unsigned);\n');(t/'stdio.h').write_text('int printf(const char *,...);\n');(t/'string.h').write_text('#include <stddef.h>\nvoid *memset(void *,int,size_t);void *memcpy(void *,const void *,size_t);int memcmp(const void *,const void *,size_t);\n')
  objects=[]
  for n,source in enumerate(sources):
   obj=t/(str(n)+'.o');command([*flags,*inc,'-I',t,'-c',source,'-o',obj]);objects.append(obj)
  script=t/'frame.ld';script.write_text('SECTIONS { .text 0x850000 : { *(.text*) } .rodata : { *(.rodata*) } .data 0x200100 : { *(.data*) } .bss : { *(.bss*) } /DISCARD/ : { *(.ARM.exidx*) *(.ARM.extab*) } }')
  bounds={'pwn_assert_fail':0x5001,'printf':0x5021,'memset':0x5041,'memcmp':0x5061,'memcpy':0x5081,'__aeabi_memcpy4':0x5081,'__aeabi_memcpy':0x5081,'__aeabi_memclr4':0x50a1};image=t/'frame.elf';command([LLD,'--gc-sections','-T',script,'--entry=main',*[f'--defsym={n}={a}' for n,a in bounds.items()],*objects,'-o',image])
  elf=ELFFile(io.BytesIO(image.read_bytes()));symbols={s.name:s['st_value'] for s in elf.get_section_by_name('.symtab').iter_symbols() if s.name};cpu=Uc(UC_ARCH_ARM,UC_MODE_THUMB|UC_MODE_MCLASS);cpu.mem_map(0,0x10000);cpu.mem_map(0x850000,0x10000);cpu.mem_map(0x200000,0x20000)
  for s in elf.iter_sections():
   if s['sh_flags']&2 and s['sh_type']!='SHT_NOBITS' and s['sh_size']:cpu.mem_write(s['sh_addr'],s.data())
  seen=set()
  def returned(v=0):cpu.reg_write(UC_ARM_REG_R0,v&0xffffffff);cpu.reg_write(UC_ARM_REG_PC,cpu.reg_read(UC_ARM_REG_LR))
  def hook(c,a,size,user):
   p,b,n=[c.reg_read(r) for r in (UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_R2)]
   if a==0x5000:raise AssertionError('compiled renderer assertion line'+str(p))
   if a in (0x5020,0x5040,0x5060,0x5080,0x50a0):
    seen.add(a)
    if a==0x5020:assert b==EXPECTED;returned()
    elif a==0x5040:c.mem_write(p,bytes([b&255])*n);returned(p)
    elif a==0x5080:c.mem_write(p,bytes(c.mem_read(b,n)));returned(p)
    elif a==0x50a0:c.mem_write(p,bytes(b));returned()
    else:returned(int(bytes(c.mem_read(p,n))!=bytes(c.mem_read(b,n))))
   elif a<0x10000 and a!=0x1000:raise AssertionError(hex(a))
  cpu.hook_add(UC_HOOK_CODE,hook);regs=[UC_ARM_REG_R4,UC_ARM_REG_R5,UC_ARM_REG_R6,UC_ARM_REG_R7,UC_ARM_REG_R8,UC_ARM_REG_R9,UC_ARM_REG_R10,UC_ARM_REG_R11];saved={reg:0x12340000+n for n,reg in enumerate(regs)}
  for reg,value in saved.items():cpu.reg_write(reg,value)
  cpu.mem_write(0x203000,bytes([0xa5])*32);cpu.reg_write(UC_ARM_REG_SP,0x203000);cpu.reg_write(UC_ARM_REG_LR,0x1001);cpu.emu_start(symbols['main']|1,0x1000,count=40000000)
  assert cpu.reg_read(UC_ARM_REG_PC)==0x1000 and cpu.reg_read(UC_ARM_REG_SP)==0x203000
  assert all(cpu.reg_read(reg)==value for reg,value in saved.items());assert bytes(cpu.mem_read(0x203000,32))==bytes([0xa5])*32
  assert int.from_bytes(cpu.mem_read(symbols['numeric_checks'],4),'little')==EXPECTED
  result=dict(host_sanitizers=host_result,compiled_m0_checks=EXPECTED,payload_restore_pairs=577,actual_device_source_sha256=sha(H/'device.c'),captured_display_is_fixture_only=True,physical_submission_or_completion_claimed=False,callee_saved_sp_and_redzone_preserved=True,standard_library_boundaries=[hex(a) for a in sorted(seen)])
 result['source_sha256']={str(p):sha(p) for p in sources+[HERE/'placement.h',H/'hid_runtime.h',H/'platform.h']}
 (HERE/'focused-commands.json').write_text(json.dumps(commands,indent=2)+'\n');(HERE/'focused-checks.json').write_text(json.dumps(result,indent=2)+'\n');return result
def main():
 frozen=json.loads((HERE/'frozen-inputs.json').read_text());assert all(sha(Path(p))==v for p,v in frozen.items())
 inputs=json.loads((H/'release-status.json').read_text())['sources_sha256'];assert len(inputs)==195 and all(sha(ROOT/n)==v for n,v in inputs.items())
 change=json.loads((HERE/'source-change.json').read_text());assert (PURE/'placement.c').read_text().replace(change['old'],change['new'])==(HERE/'placement.c').read_text();assert sha(HERE/'placement.h')==sha(PURE/'placement.h')
 samples=H.parent/'display-transport-port/model-ownership-review/model-checks.json'
 for frame in ['03003f7f403f3f320315082800000000','03010000065b4f320315000000000000','03013977383800640315000000000000']:assert frame in samples.read_text()
 pc=[("HERE/'placement.c'","VARIANT/'placement.c'"),("build=HERE/'build'","build=VARIANT/'pure-build'"),("(HERE/'checks.json').write_text","(VARIANT/'pure-checks.json').write_text"),("(HERE/'commands.json').write_text","(VARIANT/'pure-commands.json').write_text")]
 pa=legacy('numeric_pure_variant',PURE/'check_placement.py',pc,{'VARIANT':HERE});sys.path.insert(0,str(STAGED))
 sc=[("HERE/'placement_bridge.c'","BRIDGE/'placement_bridge.c'"),("H/'placement-binding/placement.c'","VARIANT/'placement.c'"),("H/'placement-binding/build/placement-m0.o'","VARIANT/'pure-build/placement-m0.o'"),("build=HERE/'build'","build=VARIANT/'staged-build'"),("(HERE/'checks.json').write_text","(VARIANT/'staged-checks.json').write_text"),("(HERE/'commands.json').write_text","(VARIANT/'staged-commands.json').write_text")]
 sa=legacy('numeric_staged_variant',STAGED/'check_staged.py',sc,{'VARIANT':HERE,'BRIDGE':BRIDGE})
 if (HERE/'focused-checks.json').is_file():
  parity=json.loads((HERE/'focused-checks.json').read_text());assert all(sha(Path(p))==v for p,v in parity['source_sha256'].items())
  assert parity['compiled_m0_checks']==EXPECTED and parity['callee_saved_sp_and_redzone_preserved']
 else:parity=focused()
 pure=json.loads((HERE/'pure-checks.json').read_text());staged=json.loads((HERE/'staged-checks.json').read_text());bp=json.loads((PURE/'checks.json').read_text());bs=json.loads((BRIDGE/'checks.json').read_text())
 assert all(sha(Path(p))==v for p,v in frozen.items()) and all(sha(ROOT/n)==v for n,v in inputs.items())
 report=dict(show_source_only_variant=True,source_change=change,pure_test_adapter=pa,staged_test_adapter=sa,focused=parity,native_frame_receipt_sha256=sha(samples),pure_module_bytes=pure['module']['flash_bytes'],pure_module_delta=pure['module']['flash_bytes']-bp['module']['flash_bytes'],staged_flash_bytes=staged['flash_bytes'],staged_delta_vs168ef=staged['flash_bytes']-bs['flash_bytes'],candidate_sha256=staged['candidate_sha256'],candidate_path=staged['candidate_path'],roots=staged['roots'],staging_exports=staged['staging_exports'],unbound_ports=staged['unbound_ports'],storage=staged['storage'],frozen_inputs_unchanged=True,canonical195_inputs_unchanged=True,source_sha256={str(p.relative_to(ROOT)):sha(p) for p in [HERE/'placement.c',HERE/'placement.h',HERE/'numeric_frame_test.c',Path(__file__)]},production_selected=False,physical_completion_claimed=False,flash_ready=False)
 (HERE/'checks.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps({k:report[k] for k in ['pure_module_bytes','pure_module_delta','staged_flash_bytes','staged_delta_vs168ef','candidate_sha256','unbound_ports','flash_ready']},indent=2))
if __name__=='__main__':main()
