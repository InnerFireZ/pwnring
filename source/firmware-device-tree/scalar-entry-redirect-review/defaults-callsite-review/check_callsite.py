#!/usr/bin/env python3
"""Execute only guarded BL8272b0, then stop before8272b4; no caller expansion."""
from pathlib import Path
import hashlib,importlib.util,io,json,struct,subprocess,sys,tempfile
sys.dont_write_bytecode=True
from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB,CS_MODE_MCLASS
from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection
from unicorn.arm_const import *
HERE=Path(__file__).resolve().parent;ROOT=HERE.parents[3];BASE=ROOT/'analysis/r11c-1304-stock'
OWNERS=BASE/'display-transport-port/model-producer-review/bulk-wrapper-prototype/two-owner'
s=importlib.util.spec_from_file_location('frozen_two_owner_fixture',OWNERS/'check_owners.py');owners=importlib.util.module_from_spec(s);s.loader.exec_module(owners)
CALL=0x8272b0;AFTER=0x8272b4;DEFAULT=0x83b29e;STATE=owners.STATE;REGS=owners.REGS;BIAS=owners.BIAS
ORIGINAL=bytes.fromhex('13f0f5ff');commands=[]
def sha(b):return hashlib.sha256(b).hexdigest()
def run(args):
 args=list(map(str,args));commands.append(args);p=subprocess.run(args,capture_output=True,text=True,timeout=60);assert not p.returncode,p.stdout+p.stderr
class CallsiteMachine(owners.Machine):
 def code(self,c,a,n,u):
  if self.phase in ('original','wrapper'):
   if a==CALL:
    assert n==4 and bytes(c.mem_read(CALL,4))==self.expected_bl;self.caller_instructions.append(a);return
   if a==AFTER:self.landed=True;c.emu_stop();return
   if a==self.symbols['pwn_cfg_defaults_write']&~1:
    assert self.phase=='wrapper' and c.reg_read(UC_ARM_REG_LR)==AFTER|1;self.wrapper_entries+=1
   if a==DEFAULT:
    if self.phase=='original':assert c.reg_read(UC_ARM_REG_LR)==AFTER|1
    self.default_entries+=1
   assert a>>12!=CALL>>12,('Other caller-page instruction',hex(a))
  super().code(c,a,n,u)
 def invoke_callsite(self,wrapped,redirect,flags,sp_mod,page,repeat):
  c=self.c;self.owner='defaults';self.phase='wrapper' if wrapped else 'original';self.scenario='ready'
  self.stack=0x203000+sp_mod;self.low_sp=self.stack;self.events=[];self.native_writes=[];self.handles=[];self.notifications=[];self.helper_calls=[];self.critical=False;self.boundary=None;self.paused=False
  self.landed=False;self.caller_instructions=[];self.wrapper_entries=0;self.default_entries=0
  self.expected_bl=redirect if wrapped else ORIGINAL;c.mem_write(CALL,self.expected_bl)
  c.mem_write(0x83b2a6,struct.pack('<H',0x2100|page));self.ins.pop(0x83b2a6,None)
  if not repeat:
   config=bytes([1,1,3,6,12,1,0,0])+struct.pack('<I',0x845e61)+bytes([0,1])+struct.pack('<HH',480,1200)+bytes(6);c.mem_write(0x20dbc0,config)
  for k,r in enumerate(REGS):c.reg_write(r,0xa5000000+repeat*0x100+k)
  c.reg_write(UC_ARM_REG_R0,0x202000);c.reg_write(UC_ARM_REG_SP,self.stack);c.reg_write(UC_ARM_REG_LR,0x13570001);c.reg_write(UC_ARM_REG_APSR,flags);c.reg_write(UC_ARM_REG_PRIMASK,self.prior)
  c.mem_write(self.stack-224,b'\x7c'*32);c.mem_write(self.stack,b'\xa6'*32)
  before_body=bytes(c.mem_read(DEFAULT,42));before_scalar=bytes(c.mem_read(0x83a844,16));start=CALL|1
  while True:
   c.emu_start(start,0,count=10000)
   if not self.paused:break
   self.paused=False;self.observe_boundary();start=c.reg_read(UC_ARM_REG_PC)|1
  assert self.landed and c.reg_read(UC_ARM_REG_PC)==AFTER and self.caller_instructions==[CALL]
  assert self.default_entries==1 and self.wrapper_entries==int(wrapped)
  assert c.reg_read(UC_ARM_REG_SP)==self.stack and c.reg_read(UC_ARM_REG_PRIMASK)==self.prior and not self.critical
  assert bytes(c.mem_read(self.stack-224,32))==b'\x7c'*32 and bytes(c.mem_read(self.stack,32))==b'\xa6'*32
  assert bytes(c.mem_read(STATE-4,4))==b'\x5a'*4 and bytes(c.mem_read(STATE+8,4))==b'\x5a'*4
  assert bytes(c.mem_read(DEFAULT,42))==before_body and bytes(c.mem_read(0x83a844,16))==before_scalar
  assert len(self.native_writes)==8 and len(self.notifications)==1 and len(self.helper_calls)==3
  return dict(registers=[c.reg_read(r) for r in REGS],apsr=c.reg_read(UC_ARM_REG_APSR),config=bytes(c.mem_read(0x20dbc0,24)).hex(),stores=self.native_writes,notification_args=self.notifications[0]['args'],notification_r12=self.notifications[0]['r12'],helper_calls=self.helper_calls,return_pc=hex(c.reg_read(UC_ARM_REG_PC)))
def main():
 checkpoint=OWNERS/'checkpoint.json';frozen=checkpoint.read_bytes();manifest=json.loads(frozen);assert all(sha((OWNERS/n).read_bytes())==pin for n,pin in manifest['files'].items())
 owner_proof=json.loads((OWNERS/'checks.json').read_text());assert all(sha(Path(p).read_bytes())==pin for p,pin in owner_proof['source_hashes'].items())
 raw=owners.bulk.f.ORIGINAL.read_bytes();assert sha(raw)==owners.bulk.f.PIN and raw[CALL-BIAS:AFTER-BIAS]==ORIGINAL
 md=Cs(CS_ARCH_ARM,CS_MODE_THUMB|CS_MODE_MCLASS);i=next(md.disasm(ORIGINAL,CALL));assert i.size==4 and i.mnemonic=='bl' and i.op_str=='#0x83b29e'
 combined=ELFFile(io.BytesIO((OWNERS/'build/owners-and-core.o').read_bytes()));undefined=[x.name for x in combined.get_section_by_name('.symtab').iter_symbols() if x.name and x['st_shndx']=='SHN_UNDEF'];assert undefined==[owners.bulk.STATE_SYMBOL]
 core=owners.CORE/'build/config-revision-m0.o';scalar=owners.SCALAR/'build/scalar-wrappers.o';obj=OWNERS/'build/owner-wrappers.o'
 assert sha(core.read_bytes())=='411e2576a319cfe58b6ab56101edefbc5bac0085dbaf4510efdff1aaf222c7b9'
 # Synthetic RAM/overlay only; deliberately do NOT call stock.initialize/boot.
 ram=bytes(0x6300);overlay=bytes(0x100)
 assembly='''.syntax unified
.cpu cortex-m0plus
.thumb
.extern pwn_cfg_defaults_write
.type pwn_cfg_defaults_write,%function
.section .defaults_callsite,"ax",%progbits
.global proof_defaults_callsite
.thumb_func
proof_defaults_callsite:
 bl pwn_cfg_defaults_write
.size proof_defaults_callsite,.-proof_defaults_callsite
'''
 with tempfile.TemporaryDirectory(prefix='r11c-default-call-',dir='/tmp') as tmp:
  t=Path(tmp);source=t/'caller.S';source.write_text(assembly);caller=t/'caller.o';v=t/'veneer.o';flags=['clang','--target=arm-none-eabi','-mcpu=cortex-m0plus','-mthumb','-c']
  run(flags+[source,'-o',caller]);run(flags+[owners.VENEER/'redirect.S','-o',v])
  ce=ELFFile(io.BytesIO(caller.read_bytes()));sym=ce.get_section_by_name('.symtab');relocs=[(r['r_info_type'],sym.get_symbol(r['r_info_sym']).name) for section in ce.iter_sections() if isinstance(section,RelocationSection) for r in section.iter_relocations()];assert relocs==[(10,'pwn_cfg_defaults_write')]
  layout='ENTRY(proof_defaults_callsite)\nUNBOUND_pwn_cfg_revision_state = 0x201000;\nUNBOUND_scalar0_mutation = pwn_cfg_scalar0_write;\nUNBOUND_scalar12_mutation = pwn_cfg_scalar12_write;\nSECTIONS { .defaults_callsite 0x8272b0 : { *(.defaults_callsite) } .redirect12 0x83ae1e : { *(.redirect12) } .scalar_veneer0 0x83a844 : { *(.trampoline0) } .scalar_veneer12 0x83a84c : { *(.trampoline12) } .bulk_veneer 0x83a854 : { *(.text.pwn_cfg_bulk_veneer) } .bulk_proxy 0x83a85c : { *(.text.pwn_cfg_bulk_original_proxy) } .owners 0x880000 : { *(.text.pwn_cfg_owner_wrappers) } .scalar_wrappers 0x880100 : { *(.text.pwn_cfg_scalar_wrappers) } .core : { *(.text*) *(.rodata*) } /DISCARD/ : { *(.redirect0) *(.ARM.exidx*) *(.ARM.extab*) } }\n'
  ld=t/'fixture.ld';ld.write_text(layout);target=t/'fixture.elf';run([owners.bulk.LLD,'-T',ld,obj,core,scalar,v,caller,'-o',target]);elf=ELFFile(io.BytesIO(target.read_bytes()));section=elf.get_section_by_name('.defaults_callsite');assert int(section['sh_size'])==4 and int(section['sh_addr'])==CALL
  redirect=section.data();instruction=next(md.disasm(redirect,CALL));symbols={x.name:int(x['st_value']) for x in elf.get_section_by_name('.symtab').iter_symbols() if x.name};destination=symbols['pwn_cfg_defaults_write'];assert destination&1 and instruction.mnemonic=='bl' and instruction.size==4 and int(instruction.op_str[1:],16)==destination&~1
  cases=[]
  for sp_mod in (0,4):
   for prior in (0,1):
    m=CallsiteMachine(raw,ram,overlay,elf,prior);baseline=CallsiteMachine(raw,ram,overlay,elf,prior);assert m.core('pwn_cfg_boot_init',STATE)==1
    m.clobber=baseline.clobber=bool(prior+sp_mod//4&1);page=1 if m.clobber else 3
    for repeat in (0,1):
     flags_in=(0,0x60000000,0x90000000,0xf0000000)[prior+sp_mod//4+repeat]
     expected=baseline.invoke_callsite(False,redirect,flags_in,sp_mod,page,repeat);actual=m.invoke_callsite(True,redirect,flags_in,sp_mod,page,repeat);assert actual==expected
     assert m.state()==(2+repeat,0,1) and m.events[0][:2]==['begin','defaults']
     commit=next(j for j,e in enumerate(m.events) if e[:2]==['commit','defaults']);assert commit>max(j for j,e in enumerate(m.events) if e[0] in ('native_store','notification','opaque_init'))
     assert len(m.handles)==1 and m.handles[0][1]%8==0
     cases.append(dict(incoming_sp_mod8=sp_mod,prior_primask=prior,repeat_index=repeat,default_page=page,opaque_helpers_clobber=m.clobber,all_post_body_observables_equal=True,post_body_registers=actual['registers'],post_body_apsr=hex(actual['apsr']),post_body_pc=actual['return_pc'],state_after=list(m.state()),stores=actual['stores'],events=m.events,caller_instructions_executed=[hex(CALL)],stopped_before_instruction=hex(AFTER)))
  assert len(cases)==8
  assert checkpoint.read_bytes()==frozen and all(sha((OWNERS/n).read_bytes())==pin for n,pin in manifest['files'].items())
  assert all(sha(Path(p).read_bytes())==pin for p,pin in owner_proof['source_hashes'].items())
  report=dict(checker_sha256=sha(Path(__file__).read_bytes()),stock_sha256=owners.bulk.f.PIN,frozen_owner_checkpoint_sha256=sha(frozen),frozen_owner_inputs_unchanged=True,owner_source_dependencies_match=True,guarded_original_call=dict(address=hex(CALL),bytes=ORIGINAL.hex(),decoded_target='0x83b29e'),emulator_only_redirect=dict(bytes=redirect.hex(),decoded_target=hex(destination&~1),thumb_function_symbol=hex(destination),relocation_type=10,target='real frozen pwn_cfg_defaults_write'),caller_object_audit=owners.bulk.audit.audit(caller),caller_object_sha256=sha(caller.read_bytes()),caller_assembly=assembly,cases=cases,paired_cases=8,native_comparison_executions=16,only_original_caller_instruction_executed='8272b0,4-byte BL',stop_before='8272b4',caller_body_expanded=False,original_defaults_body_used=True,opaque_boundaries_modeled=['82c7c2','83b6d4','83b32a','83adf4'],state_synthetic=True,synthetic_core_boot_api_only=True,native_boot_or_loader_executed=False,production_state_unbound=True,default_callsite_installed=False,production_or_packing_changed=False,allocation=False,privilege_or_actual_context_proved=False,device_calls=0,flash_ready=False)
  (HERE/'checks.json').write_text(json.dumps(report,indent=2)+'\n')
  (HERE/'commands.json').write_text(json.dumps([[x.replace(str(t),'${FIXTURE_TMP}') for x in command] for command in commands],indent=2)+'\n')
 print('PASS:8 guarded caller pairs/16 executions;only BL8272b0 then stop8272b4;actual defaults/core,repeat generations2/3;frozen inputs unchanged')
if __name__=='__main__':main()
