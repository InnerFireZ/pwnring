#!/usr/bin/env python3
"""Compiled Thumb1 redirect mechanics; no production provider or allocation."""
from pathlib import Path
import hashlib,io,json,struct,subprocess,tempfile
from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection
from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
from unicorn import Uc,UC_ARCH_ARM,UC_MODE_THUMB,UC_MODE_MCLASS,UC_HOOK_CODE,UC_HOOK_MEM_WRITE
from unicorn.arm_const import *
HERE=Path(__file__).resolve().parent;ROOT=HERE.parents[2];BIAS=0x825fb0
PIN='2d0f480efde36a17bdd1896020fff2a4f2b3105da72077b1d0b9664a29aaf1c2'
REGS=[UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_R2,UC_ARM_REG_R3,UC_ARM_REG_R4,UC_ARM_REG_R5,UC_ARM_REG_R6,UC_ARM_REG_R7,UC_ARM_REG_R8,UC_ARM_REG_R9,UC_ARM_REG_R10,UC_ARM_REG_R11,UC_ARM_REG_R12,UC_ARM_REG_SP,UC_ARM_REG_LR]
def sha(b):return hashlib.sha256(b).hexdigest()
def main():
 raw=(ROOT/'firmware/original/R11C_1304/RT11C_1.00.17_251215.bin').read_bytes();assert sha(raw)==PIN
 assert raw[0x83ae10-BIAS:0x83ae18-BIAS].hex()=='f249002808707047'
 assert raw[0x83ae1e-BIAS:0x83ae24-BIAS].hex()=='ef4908737047'
 assert struct.unpack_from('<I',raw,0x83b1dc-BIAS)[0]==0x20dbc0
 source_receipt=ROOT/'analysis/r11c-1304-stock/display-transport-port/model-producer-review/alias-closure/chunk3-checks.json'
 previous=json.loads(source_receipt.read_text());assert previous['stock_sha256']==PIN
 for a,z in ((0x83ae10,0x83ae18),(0x83ae1e,0x83ae24)):
  unit=next(x for x in previous['five_functions'] if x['start']==hex(a));assert unit['sha256']==sha(raw[a-BIAS:z-BIAS])
 callback=ROOT/'analysis/r11c-1304-stock/legacy-hid-retirement/callback-reclaim-review/callback-contract.json'
 cave=next(x for x in json.loads(callback.read_text())['overwrite_ranges'] if x['start']=='0x83a844')
 assert cave['end_exclusive']=='0x83a8ac' and cave['bytes']==104
 assert sha(raw[0x83a844-BIAS:0x83a8ac-BIAS])==cave['sha256']
 fixture='''.syntax unified
.cpu cortex-m0plus
.thumb
/* FIXTURE ONLY: copies original setter behavior, not a revision provider. */
.section .fixture0,"ax",%progbits
.global UNBOUND_scalar0_mutation
.thumb_func
UNBOUND_scalar0_mutation:
 ldr r1,1f
 cmp r0,#0
 strb r0,[r1]
 bx lr
.balign 4
1: .word 0x20dbc0
.section .fixture12,"ax",%progbits
.global UNBOUND_scalar12_mutation
.thumb_func
UNBOUND_scalar12_mutation:
 ldr r1,1f
 strb r0,[r1,#12]
 bx lr
.balign 4
1: .word 0x20dbc0
'''
 with tempfile.TemporaryDirectory(prefix='r11c-scalar-redirect-',dir='/tmp') as tmp:
  t=Path(tmp);obj=t/'redirect.o';fake=t/'fixture.S';fake.write_text(fixture);fakeobj=t/'fixture.o';linked=t/'mechanics.elf';script=t/'mechanics.ld'
  flags=['clang','--target=arm-none-eabi','-mcpu=cortex-m0plus','-mthumb','-c']
  subprocess.run(flags+[str(HERE/'redirect.S'),'-o',str(obj)],check=True)
  prototype=ELFFile(io.BytesIO(obj.read_bytes()));symbols=prototype.get_section_by_name('.symtab')
  undefined=[s.name for s in symbols.iter_symbols() if s.name and s['st_shndx']=='SHN_UNDEF']
  assert set(undefined)=={'UNBOUND_scalar0_mutation','UNBOUND_scalar12_mutation'}
  relocations=[]
  for sec in prototype.iter_sections():
   if isinstance(sec,RelocationSection):
    for r in sec.iter_relocations():relocations.append(dict(section=sec.name,offset=r['r_offset'],type=r['r_info_type'],symbol=symbols.get_symbol(r['r_info_sym']).name))
  assert sorted(x['type'] for x in relocations)==[2,2,102,102]
  subprocess.run(flags+[str(fake),'-o',str(fakeobj)],check=True)
  script.write_text('ENTRY(redirect0)\nSECTIONS { .redirect0 0x83ae10 : { *(.redirect0) } .redirect12 0x83ae1e : { *(.redirect12) } .trampoline0 0x83a844 : { *(.trampoline0) } .trampoline12 0x83a850 : { *(.trampoline12) } .fixture0 0x848000 : { *(.fixture0) } .fixture12 0x848020 : { *(.fixture12) } /DISCARD/ : { *(.ARM.exidx*) } }\n')
  linker=ROOT/'analysis/hid-project/tools/lld/usr/lib/llvm-21/bin/ld.lld'
  subprocess.run([str(linker),'-T',str(script),str(obj),str(fakeobj),'-o',str(linked)],check=True)
  elf=ELFFile(io.BytesIO(linked.read_bytes()));sections={n:elf.get_section_by_name(n) for n in ('.redirect0','.redirect12','.trampoline0','.trampoline12','.fixture0','.fixture12')}
  assert [len(sections[n].data()) for n in sections]==[2,2,12,12,12,12]
  md=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
  redirects=[]
  for entry,target,n,tr in ((0x83ae10,0x83a844,'.redirect0','.trampoline0'),(0x83ae1e,0x83a850,'.redirect12','.trampoline12')):
   delta=target-(entry+4);assert -2048<=delta<=2046 and not delta&1
   expected=struct.pack('<H',0xe000|((delta//2)&0x7ff));assert sections[n].data()==expected
   ins=next(md.disasm(expected,entry));assert ins.mnemonic=='b' and int(ins.op_str[1:],16)==target
   data=sections[tr].data();assert data[:8].hex()=='03b40148019001bd'
   literal=struct.unpack_from('<I',data,8)[0];assert literal in (0x848001,0x848021) and literal&1
   redirects.append(dict(entry=hex(entry),original=raw[entry-BIAS:entry-BIAS+2].hex(),redirect=expected.hex(),target=hex(target),signed_pc_delta=delta,trampoline=data.hex(),fixture_only_thumb_literal=hex(literal)))
  def execute(entry,value,flags,redirect):
   c=Uc(UC_ARCH_ARM,UC_MODE_THUMB|UC_MODE_MCLASS);c.mem_map(0x820000,0x30000);c.mem_write(BIAS,raw);c.mem_map(0x200000,0x10000);c.mem_map(0x1000,0x1000)
   if redirect:
    for s in sections.values():c.mem_write(s['sh_addr'],s.data())
   for i,r in enumerate(REGS):c.reg_write(r,0xa5000100+i)
   c.reg_write(UC_ARM_REG_R0,value);sp=0x203000+(8 if flags&0x80000000 else 0);lr=0x1021 if flags&0x40000000 else 0x1001
   c.reg_write(UC_ARM_REG_SP,sp);c.reg_write(UC_ARM_REG_LR,lr);c.reg_write(UC_ARM_REG_APSR,flags)
   c.mem_write(sp-40,b'\x5a'*32);c.mem_write(sp,b'\xa6'*32);c.mem_write(0x20dbb8,b'\xa5'*32)
   initial=([c.reg_read(r) for r in REGS],c.reg_read(UC_ARM_REG_APSR)&0xf8000000);boundary=[];writes=[]
   def code(cpu,a,n,u):
    if a==lr&~1:cpu.emu_stop();return
    if a in (0x848000,0x848020):
     assert ([cpu.reg_read(r) for r in REGS],cpu.reg_read(UC_ARM_REG_APSR)&0xf8000000)==initial
     boundary.append(a)
    spans=((entry,entry+(8 if entry==0x83ae10 else 6)),) if not redirect else ((entry,entry+2),(0x83a844,0x83a84c),(0x83a850,0x83a858),(0x848000,0x848008),(0x848020,0x848026))
    assert any(x<=a<z for x,z in spans),hex(a)
   def write(cpu,access,a,n,v,u):
    assert (sp-8<=a and a+n<=sp) or (a==(0x20dbc0 if entry==0x83ae10 else 0x20dbcc) and n==1)
    writes.append((a,n))
   c.hook_add(UC_HOOK_CODE,code);c.hook_add(UC_HOOK_MEM_WRITE,write);c.emu_start(entry|1,0,count=80)
   assert c.reg_read(UC_ARM_REG_PC)==lr&~1
   assert bytes(c.mem_read(sp-40,32))==b'\x5a'*32 and bytes(c.mem_read(sp,32))==b'\xa6'*32
   assert len(boundary)==int(redirect)
   return [c.reg_read(r) for r in REGS],c.reg_read(UC_ARM_REG_APSR)&0xf8000000,bytes(c.mem_read(0x20dbb8,32)).hex()
  cases=[]
  for entry in (0x83ae10,0x83ae1e):
   for value in (0,0x100,0x80000000,0xffffffff):
    for flags in (0,0x60000000,0x90000000,0xf0000000):
     old=execute(entry,value,flags,False);new=execute(entry,value,flags,True);assert old==new
     cases.append(dict(entry=hex(entry),r0=hex(value),initial_flags=hex(flags),returned_flags=hex(new[1]),all_registers_lr_sp_memory_equal=True))
  report=dict(stock_sha256=PIN,checker_sha256=sha(Path(__file__).read_bytes()),redirect_source_sha256=sha((HERE/'redirect.S').read_bytes()),prior_setter_receipt_sha256=sha(source_receipt.read_bytes()),callback_contract_sha256=sha(callback.read_bytes()),prototype_object_sha256=sha(obj.read_bytes()),undefined_production_providers=undefined,relocations=relocations,planned_redirects=redirects,native_original_vs_redirect_pairs=len(cases),native_executions=2*len(cases),cases=cases,source_guards=[dict(address=hex(a),expected=raw[a-BIAS:a-BIAS+n].hex()) for a,n in ((0x83ae0a,14),(0x83ae18,18),(0x83b1dc,4),(0x83a840,4),(0x83a8ac,2))],slot_original_sha256=cave['sha256'],trampoline_bytes=24,transient_stack_bytes=8,provider_entry_registers_lr_sp_flags_equal=True,mutation_provider_bound=False,fixture_target_behavior='Copies only existing scalar stores/CMP for ABI mechanics; no revision/provider behavior or fake success.',slot_currently_occupied=True,name_helper_relocated=False,allocation_performed=False,production_linker_or_packing_changed=False,firmware_output_created=False,device_calls=0,flash_ready=False)
  (HERE/'redirect-checks.json').write_text(json.dumps(report,indent=2)+'\n')
  print('PASS:32 native original/redirect pairs;2B B16 entries,24B veneers,8B transient stack;LR/all registers/flags preserved;providers UNBOUND/slot occupied')
if __name__=='__main__':main()
