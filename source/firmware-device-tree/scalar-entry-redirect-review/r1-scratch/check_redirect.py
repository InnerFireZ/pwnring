#!/usr/bin/env python3
"""Isolated dead-R1 veneer option; no provider, allocation or historical edits."""
from pathlib import Path
import hashlib,io,json,struct,subprocess,tempfile
from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
from capstone.arm import ARM_REG_R1,ARM_REG_PC,ARM_OP_MEM
from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection
from unicorn import Uc,UC_ARCH_ARM,UC_MODE_THUMB,UC_MODE_MCLASS,UC_HOOK_CODE,UC_HOOK_MEM_WRITE
from unicorn.arm_const import *
HERE=Path(__file__).resolve().parent;ROOT=HERE.parents[3];BIAS=0x825fb0
PIN='2d0f480efde36a17bdd1896020fff2a4f2b3105da72077b1d0b9664a29aaf1c2'
REGS=[UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_R2,UC_ARM_REG_R3,UC_ARM_REG_R4,UC_ARM_REG_R5,UC_ARM_REG_R6,UC_ARM_REG_R7,UC_ARM_REG_R8,UC_ARM_REG_R9,UC_ARM_REG_R10,UC_ARM_REG_R11,UC_ARM_REG_R12,UC_ARM_REG_SP,UC_ARM_REG_LR]
def sha(b):return hashlib.sha256(b).hexdigest()
def main():
 raw=(ROOT/'firmware/original/R11C_1304/RT11C_1.00.17_251215.bin').read_bytes();assert sha(raw)==PIN
 history=json.loads((HERE.parent/'source-checkpoint.json').read_text())
 assert all(sha((HERE.parent/n).read_bytes())==pin for n,pin in history['files'].items())
 historical=json.loads((HERE.parent/'redirect-checks.json').read_text());assert historical['stock_sha256']==PIN
 assert historical['slot_original_sha256']==sha(raw[0x83a844-BIAS:0x83a8ac-BIAS])
 for guard in historical['source_guards']:
  a=int(guard['address'],16);expected=bytes.fromhex(guard['expected']);assert raw[a-BIAS:a-BIAS+len(expected)]==expected
 assert raw[0x83ae10-BIAS:0x83ae18-BIAS].hex()=='f249002808707047'
 assert raw[0x83ae1e-BIAS:0x83ae24-BIAS].hex()=='ef4908737047'
 assert struct.unpack_from('<I',raw,0x83b1dc-BIAS)[0]==0x20dbc0
 md=Cs(CS_ARCH_ARM,CS_MODE_THUMB);md.detail=True;dead_r1=[]
 for a in (0x83ae10,0x83ae1e):
  i=next(md.disasm(raw[a-BIAS:a-BIAS+2],a));reads,writes=i.regs_access()
  assert i.mnemonic=='ldr' and i.operands[0].reg==ARM_REG_R1 and not i.update_flags
  assert ARM_REG_R1 not in reads and ARM_REG_R1 in writes and i.operands[1].type==ARM_OP_MEM and i.operands[1].mem.base==ARM_REG_PC
  dead_r1.append(dict(entry=hex(a),first_instruction=i.mnemonic+' '+i.op_str,incoming_r1_read=False,flags_modified=False))
 fixture='''.syntax unified
.cpu cortex-m0plus
.thumb
/* Fixture copies original scalar bodies only; no revision mutation provider. */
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
 with tempfile.TemporaryDirectory(prefix='r11c-dead-r1-',dir='/tmp') as tmp:
  t=Path(tmp);obj=t/'redirect.o';fake=t/'fixture.S';fake.write_text(fixture);fakeobj=t/'fixture.o';linked=t/'mechanics.elf';script=t/'mechanics.ld'
  flags=['clang','--target=arm-none-eabi','-mcpu=cortex-m0plus','-mthumb','-c']
  subprocess.run(flags+[str(HERE/'redirect.S'),'-o',str(obj)],check=True)
  proto=ELFFile(io.BytesIO(obj.read_bytes()));sym=proto.get_section_by_name('.symtab')
  undefined=[s.name for s in sym.iter_symbols() if s.name and s['st_shndx']=='SHN_UNDEF'];assert set(undefined)=={'UNBOUND_scalar0_mutation','UNBOUND_scalar12_mutation'}
  relocs=[]
  for s in proto.iter_sections():
   if isinstance(s,RelocationSection):
    for r in s.iter_relocations():relocs.append(dict(section=s.name,offset=r['r_offset'],type=r['r_info_type'],symbol=sym.get_symbol(r['r_info_sym']).name))
  assert sorted(x['type'] for x in relocs)==[2,2,102,102]
  subprocess.run(flags+[str(fake),'-o',str(fakeobj)],check=True)
  script.write_text('ENTRY(redirect0)\nSECTIONS { .redirect0 0x83ae10 : { *(.redirect0) } .redirect12 0x83ae1e : { *(.redirect12) } .trampoline0 0x83a844 : { *(.trampoline0) } .trampoline12 0x83a84c : { *(.trampoline12) } .fixture0 0x848000 : { *(.fixture0) } .fixture12 0x848020 : { *(.fixture12) } /DISCARD/ : { *(.ARM.exidx*) } }\n')
  subprocess.run([str(ROOT/'analysis/hid-project/tools/lld/usr/lib/llvm-21/bin/ld.lld'),'-T',str(script),str(obj),str(fakeobj),'-o',str(linked)],check=True)
  elf=ELFFile(io.BytesIO(linked.read_bytes()));sections={n:elf.get_section_by_name(n) for n in ('.redirect0','.redirect12','.trampoline0','.trampoline12','.fixture0','.fixture12')}
  assert [len(x.data()) for x in sections.values()]==[2,2,8,8,12,12]
  plans=[]
  for a,d,n,v in ((0x83ae10,0x83a844,'.redirect0','.trampoline0'),(0x83ae1e,0x83a84c,'.redirect12','.trampoline12')):
   delta=d-(a+4);assert not delta&1 and -2048<=delta<=2046
   assert sections[n].data()==struct.pack('<H',0xe000|((delta//2)&0x7ff))
   i=next(md.disasm(sections[n].data(),a));assert i.mnemonic=='b' and int(i.op_str[1:],16)==d
   data=sections[v].data();assert data[:4].hex()=='00490847'
   target=struct.unpack_from('<I',data,4)[0];assert target in (0x848001,0x848021) and target&1
   plans.append(dict(entry=hex(a),original=raw[a-BIAS:a-BIAS+2].hex(),redirect=sections[n].data().hex(),destination=hex(d),signed_pc_delta=delta,veneer=data.hex(),literal_address=hex(d+4),fixture_only_target=hex(target)))
  def run(entry,value,flags,r1,redirect):
   c=Uc(UC_ARCH_ARM,UC_MODE_THUMB|UC_MODE_MCLASS);c.mem_map(0x820000,0x30000);c.mem_write(BIAS,raw);c.mem_map(0x200000,0x10000);c.mem_map(0x1000,0x1000)
   if redirect:
    for s in sections.values():c.mem_write(s['sh_addr'],s.data())
   for k,r in enumerate(REGS):c.reg_write(r,0xa5001000+k)
   c.reg_write(UC_ARM_REG_R0,value);c.reg_write(UC_ARM_REG_R1,r1);sp=0x203000+(8 if flags&0x80000000 else 0);lr=0x1021 if flags&0x40000000 else 0x1001
   c.reg_write(UC_ARM_REG_SP,sp);c.reg_write(UC_ARM_REG_LR,lr);c.reg_write(UC_ARM_REG_APSR,flags)
   c.mem_write(sp-32,b'\x5a'*32);c.mem_write(sp,b'\xa6'*32);c.mem_write(0x20dbb8,b'\xa5'*32)
   initial=([c.reg_read(r) for r in REGS],c.reg_read(UC_ARM_REG_APSR)&0xf8000000);boundary=[];writes=[]
   def code(cpu,a,n,u):
    if a==lr&~1:cpu.emu_stop();return
    if a in (0x848000,0x848020):
     actual=[cpu.reg_read(r) for r in REGS];expected=list(initial[0]);expected[1]=a|1
     assert actual==expected and cpu.reg_read(UC_ARM_REG_APSR)&0xf8000000==initial[1];boundary.append(a)
    spans=((entry,entry+(8 if entry==0x83ae10 else 6)),) if not redirect else ((entry,entry+2),(0x83a844,0x83a848),(0x83a84c,0x83a850),(0x848000,0x848008),(0x848020,0x848026))
    assert any(x<=a<z for x,z in spans),hex(a)
   def write(cpu,access,a,n,v,u):
    assert a==(0x20dbc0 if entry==0x83ae10 else 0x20dbcc) and n==1
    writes.append(a)
   c.hook_add(UC_HOOK_CODE,code);c.hook_add(UC_HOOK_MEM_WRITE,write);c.emu_start(entry|1,0,count=50)
   assert c.reg_read(UC_ARM_REG_PC)==lr&~1 and len(boundary)==int(redirect) and len(writes)==1
   assert bytes(c.mem_read(sp-32,32))==b'\x5a'*32 and bytes(c.mem_read(sp,32))==b'\xa6'*32
   assert c.reg_read(UC_ARM_REG_R1)==0x20dbc0
   return [c.reg_read(r) for r in REGS],c.reg_read(UC_ARM_REG_APSR)&0xf8000000,bytes(c.mem_read(0x20dbb8,32)).hex()
  cases=[]
  for entry in (0x83ae10,0x83ae1e):
   for value in (0,0x100,0x80000000,0xffffffff):
    for flags,r1 in zip((0,0x60000000,0x90000000,0xf0000000),(0,0x20dbc0,0xffffffff,0x200000)):
     original=run(entry,value,flags,r1,False);actual=run(entry,value,flags,r1,True);assert original==actual
     cases.append(dict(entry=hex(entry),r0=hex(value),incoming_r1=hex(r1),initial_flags=hex(flags),returned_flags=hex(actual[1]),outgoing_r1='0x20dbc0',all_return_observables_match=True))
  assert all(sha((HERE.parent/n).read_bytes())==pin for n,pin in history['files'].items())
  result=dict(stock_sha256=PIN,checker_sha256=sha(Path(__file__).read_bytes()),redirect_source_sha256=sha((HERE/'redirect.S').read_bytes()),historical_checkpoint_sha256=sha((HERE.parent/'source-checkpoint.json').read_bytes()),historical_files_unchanged=True,source_guards=historical['source_guards'],slot_original_sha256=historical['slot_original_sha256'],dead_r1_proof=dead_r1,planned_redirects=plans,relocations=relocs,undefined_providers=undefined,prototype_object_sha256=sha(obj.read_bytes()),native_pairs=len(cases),native_executions=2*len(cases),cases=cases,required_provider_contract='SingleR0 argument;must ignore incomingR1 and restore outgoingR1=20dbc0,R0/native flags/other registers/LR/SP. AE10 flagsCMP full32 R0,AE1E preserves incoming flags.',veneer_bytes=16,veneer_stack_bytes=0,slot_occupied=True,name_helper_relocated=False,allocation_performed=False,mutation_provider_bound=False,fixture_is_production_provider=False,firmware_output_created=False,device_calls=0,flash_ready=False)
  (HERE/'redirect-checks.json').write_text(json.dumps(result,indent=2)+'\n')
  print('PASS:32 native pairs,varied dead incomingR1,exact finalR1/base+flags;16B veneers/0stack;providers UNBOUND,history unchanged')
if __name__=='__main__':main()
