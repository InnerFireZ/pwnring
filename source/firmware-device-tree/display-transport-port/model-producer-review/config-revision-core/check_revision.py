#!/usr/bin/env python3
"""Host sanitizers plus exact compiled M0 PRIMASK/state-machine checks."""
from pathlib import Path
import hashlib,importlib.util,io,json,subprocess,tempfile
from elftools.elf.elffile import ELFFile
from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB,CS_MODE_MCLASS
from unicorn import Uc,UC_ARCH_ARM,UC_MODE_THUMB,UC_MODE_MCLASS,UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE
from unicorn.arm_const import *
HERE=Path(__file__).resolve().parent;BASE=HERE.parents[2];ROOT=BASE.parents[1]
LLD=ROOT/'analysis/hid-project/tools/lld/usr/lib/llvm-21/bin/ld.lld'
AUDITOR=BASE/'runtime-port/notify-binding/check_notify_binding.py'
s=importlib.util.spec_from_file_location('revision_existing_audit',AUDITOR);audit=importlib.util.module_from_spec(s);s.loader.exec_module(audit)
APIS=['pwn_cfg_boot_init','pwn_cfg_write_begin','pwn_cfg_write_commit','pwn_cfg_read_begin','pwn_cfg_read_valid']
REGS=[UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_R2,UC_ARM_REG_R3]
SAVED=[UC_ARM_REG_R4,UC_ARM_REG_R5,UC_ARM_REG_R6,UC_ARM_REG_R7,UC_ARM_REG_R8,UC_ARM_REG_R9,UC_ARM_REG_R10,UC_ARM_REG_R11]
STATE=0x201000;HANDLE=0x201100;STOP=0x900000
commands=[]
def sha(b):return hashlib.sha256(b).hexdigest()
def run(args,expected=0):
 args=list(map(str,args));commands.append(args);p=subprocess.run(args,capture_output=True,text=True,timeout=60)
 assert p.returncode==expected,p.stdout+p.stderr
 return p.stdout.strip()

class Machine:
 def __init__(self,elf,prior):
  self.c=Uc(UC_ARCH_ARM,UC_MODE_THUMB|UC_MODE_MCLASS);self.c.mem_map(0x200000,0x20000);self.c.mem_map(0x880000,0x10000);self.c.mem_map(STOP,0x1000)
  self.symbols={s.name:int(s['st_value']) for s in elf.get_section_by_name('.symtab').iter_symbols() if s.name}
  self.instructions={};self.rows=[];self.accesses=0;self.span=None;self.max_span=0;self.request=None;self.paused=False;self.delivered=0;self.pending_seen=False;self.stack=0x203000
  for section in elf.iter_sections():
   if int(section['sh_flags'])&2 and section['sh_type']!='SHT_NOBITS' and int(section['sh_size']):
    self.c.mem_write(int(section['sh_addr']),section.data())
  for symbol in elf.get_section_by_name('.symtab').iter_symbols():
   if symbol['st_info']['type']=='STT_FUNC' and int(symbol['st_size']):
    section=elf.get_section(symbol['st_shndx']);start=int(symbol['st_value'])&~1;offset=start-int(section['sh_addr'])
    for i in Cs(CS_ARCH_ARM,CS_MODE_THUMB|CS_MODE_MCLASS).disasm(section.data()[offset:offset+int(symbol['st_size'])],start):self.instructions[i.address]=i
  self.c.mem_write(STATE-4,b'\x5a'*16);self.c.mem_write(STATE,bytes(8));self.c.reg_write(UC_ARM_REG_PRIMASK,prior)
  def state_access(cpu,access,a,size,value,user):
   assert cpu.reg_read(UC_ARM_REG_PRIMASK)==1
   self.accesses+=1
   if self.request:self.pending_seen=True
  def code(cpu,a,size,user):
   if a==STOP:cpu.emu_stop();return
   i=self.instructions[a]
   if self.request and self.pending_seen and cpu.reg_read(UC_ARM_REG_PRIMASK)==0:
    self.paused=True;cpu.emu_stop();return
   if i.mnemonic=='cpsid':self.span=0
   if self.span is not None:self.span+=1
   if i.mnemonic=='msr':self.max_span=max(self.max_span,self.span);self.span=None
  self.c.hook_add(UC_HOOK_CODE,code)
  self.c.hook_add(UC_HOOK_MEM_READ,state_access,begin=STATE,end=STATE+7)
  self.c.hook_add(UC_HOOK_MEM_WRITE,state_access,begin=STATE,end=STATE+7)
 def seed(self,generation=0,active=0,issued=0):self.c.mem_write(STATE,generation.to_bytes(4,'little')+active.to_bytes(2,'little')+issued.to_bytes(2,'little'))
 def state(self):return bytes(self.c.mem_read(STATE,8)).hex()
 def writer(self,p=HANDLE):
  b=bytes(self.c.mem_read(p,8));return(int.from_bytes(b[:4],'little'),int.from_bytes(b[4:],'little'))
 def call(self,name,*args):
  prior=self.c.reg_read(UC_ARM_REG_PRIMASK);call_stack=self.stack
  for i,r in enumerate(SAVED):self.c.reg_write(r,0xaabb0000+i)
  for i,r in enumerate(REGS):self.c.reg_write(r,args[i] if i<len(args) else 0)
  self.c.reg_write(UC_ARM_REG_SP,call_stack);self.c.reg_write(UC_ARM_REG_LR,STOP|1)
  start=self.symbols[name]
  while True:
   self.c.emu_start(start,STOP,count=1000)
   if not self.paused:break
   self.paused=False;context=self.c.context_save();operation=self.request;self.request=None;self.pending_seen=False
   self.delivered+=1;self.stack=(self.c.reg_read(UC_ARM_REG_SP)-0x80)&~7;operation(self);self.stack=call_stack
   self.c.context_restore(context);start=self.c.reg_read(UC_ARM_REG_PC)|1
  assert self.c.reg_read(UC_ARM_REG_PC)==STOP and self.c.reg_read(UC_ARM_REG_SP)==call_stack
  assert [self.c.reg_read(r) for r in SAVED]==[0xaabb0000+i for i in range(8)]
  assert self.c.reg_read(UC_ARM_REG_PRIMASK)==prior and self.span is None
  assert bytes(self.c.mem_read(STATE-4,4))==b'\x5a'*4 and bytes(self.c.mem_read(STATE+8,4))==b'\x5a'*4
  result=self.c.reg_read(UC_ARM_REG_R0);self.rows.append(dict(api=name,result=result,state=self.state(),prior_primask=prior));return result
 def begin(self,p=HANDLE):return self.call('pwn_cfg_write_begin',STATE,p)
 def commit(self,w):return self.call('pwn_cfg_write_commit',STATE,*w)
 def read(self):return self.call('pwn_cfg_read_begin',STATE)
 def valid(self,t):return self.call('pwn_cfg_read_valid',STATE,t)

def m0_checks(elf):
 machines=[]
 for prior in (0,1):
  m=Machine(elf,prior);machines.append(m)
  assert not m.read() and not m.begin() and m.writer()==(0,0)
  assert m.call('pwn_cfg_boot_init',STATE)==1 and not m.call('pwn_cfg_boot_init',STATE)
  old=m.read();assert old==1 and m.begin();a=m.writer();assert a==(2,1) and not m.read()
  assert m.begin();b=m.writer();assert b==(2,2)
  assert m.commit(a) and not m.commit(a) and not m.read()
  assert m.begin();c=m.writer();assert c==(2,4)
  assert not m.commit(a) and not m.commit((2,3)) and not m.commit((2,4|(1<<16)))
  assert m.commit(c) and not m.read() and m.commit(b)
  assert m.read()==2 and m.valid(2) and not m.valid(old)
  assert m.begin();a=m.writer();assert m.commit(a) and m.begin();b=m.writer()
  assert not m.commit(a) and m.commit(b) and not m.valid(2)
  assert m.begin();w=m.writer();m.c.mem_write(0x201200,b'\x02\x01');early=bytes(m.c.mem_read(0x201200,2))
  assert not m.read();m.c.mem_write(0x201201,b'\x02');assert m.commit(w)
  stable=m.read();assert stable==w[0] and m.valid(stable) and early!=bytes(m.c.mem_read(0x201200,2))
  m.seed(0xfffffffe);assert not m.begin() and m.state().startswith('ffffffff')
  assert not m.read() and not m.call('pwn_cfg_boot_init',STATE) and not m.begin() and not m.commit(b)
  m.seed(0,1,0);assert not m.call('pwn_cfg_boot_init',STATE) and not m.read()
  for recycle in (False,True):
   m=Machine(elf,prior);machines.append(m);assert m.call('pwn_cfg_boot_init',STATE)
   held=None
   for i in range(16):
    assert m.begin();w=m.writer()
    if i==0:held=w
    elif recycle:assert m.commit(w)
   assert not m.begin() and not m.read() and not m.commit(held) and not m.call('pwn_cfg_boot_init',STATE)
 # Pending preemption raised during masked state access, delivered after restore.
 def complete_interrupt(m):
  assert m.begin(HANDLE+8);w=m.writer(HANDLE+8);assert m.commit(w)
 m=Machine(elf,0);machines.append(m);assert m.call('pwn_cfg_boot_init',STATE)
 m.request=complete_interrupt;before=m.read();assert m.delivered==1 and not m.valid(before)
 m.request=complete_interrupt;assert m.begin();a=m.writer();assert m.delivered==2 and not m.read()
 assert m.commit(a) and m.read()==a[0]
 m=Machine(elf,1);machines.append(m);assert m.call('pwn_cfg_boot_init',STATE)
 m.request=complete_interrupt;assert m.read()==1 and m.delivered==0 and m.pending_seen
 return dict(calls=sum(len(m.rows) for m in machines),state_accesses=sum(m.accesses for m in machines),max_core_masked_instructions=max(m.max_span for m in machines),delivered_preemptions=sum(m.delivered for m in machines),early_intent_requires_fresh_read=True,precommit_data_counterexample=dict(early=[2,1],committed=[2,2],same_reserved_future_after_commit=True),rows=[r for m in machines for r in m.rows])

def main():
 build=HERE/'build';build.mkdir(exist_ok=True)
 flags=['--target=arm-none-eabi','-mcpu=cortex-m0plus','-mthumb','-std=c11','-Oz','-ffreestanding','-fno-builtin','-fno-jump-tables','-ffunction-sections','-fdata-sections','-fno-unwind-tables','-fno-asynchronous-unwind-tables','-fno-stack-protector','-Wall','-Wextra','-Werror']
 obj=build/'config-revision-m0.o';run(['/usr/bin/clang',*flags,'-c',HERE/'config_revision.c','-o',obj]);object_audit=audit.audit(obj);assert not object_audit['undefined']
 with tempfile.TemporaryDirectory(prefix='pwn-cfg-revision-',dir='/tmp') as d:
  d=Path(d);host=d/'host';run(['/usr/bin/clang','-std=c11','-O1','-g','-Wall','-Wextra','-Werror','-fsanitize=address,undefined','-DPWNRING_CONFIG_REV_HOST',HERE/'config_revision.c',HERE/'config_revision_test.c','-o',host]);host_result=run([host])
  wrong=d/'wrong.c';wrong.write_text('#include "config_revision.h"\nvoid wrong(struct pwn_cfg_revision*s,struct pwn_cfg_writer w){(void)pwn_cfg_read_valid(s,w.future);}\n')
  negative=subprocess.run(['/usr/bin/clang','-std=c11','-Werror','-fsyntax-only','-I',str(HERE),str(wrong)],capture_output=True,text=True);assert negative.returncode and 'incompatible type' in negative.stderr
  script=d/'core.ld';script.write_text('ENTRY(pwn_cfg_boot_init)\nSECTIONS { .text 0x880000 : { *(.text*) *(.rodata*) } /DISCARD/ : { *(.ARM.exidx*) *(.ARM.extab*) } }\n')
  target=d/'core.elf';run([LLD,'--gc-sections',*[f'--undefined={n}' for n in APIS],'-T',script,obj,'-o',target]);binary=target.read_bytes();elf=ELFFile(io.BytesIO(binary));proof=m0_checks(elf)
  allocated=[s for s in elf.iter_sections() if int(s['sh_flags'])&2];assert all(not(int(s['sh_flags'])&1) for s in allocated)
  executable_bytes=sum(int(s['sh_size']) for s in allocated)
 inputs=[HERE/'config_revision.c',HERE/'config_revision.h',HERE/'config_revision_test.c',Path(__file__),AUDITOR]
 receipt=dict(state_bytes=8,private_writer_bytes=8,private_read_bytes=4,host_sanitizers=host_result,m0=proof,object_audit=object_audit,isolated_link_bytes=executable_bytes,object_sha256=sha(obj.read_bytes()),diagnostic_elf_sha256=sha(binary),future_token_as_read_type_compile_rejected=True,source_hashes={str(p):sha(p.read_bytes()) for p in inputs},flags=flags,source_generation_hook_installed=False,canonical_allocation=False,normal_model_provided=False,submission_backend_provided=False,device_calls=0,flash_ready=False)
 (HERE/'checks.json').write_text(json.dumps(receipt,indent=2)+'\n');(HERE/'commands.json').write_text(json.dumps(commands,indent=2)+'\n')
 print(host_result);print('PASS',proof['calls'],'M0 calls;',executable_bytes,'linked code bytes;8-byte state;2 preemptions;no provider/hooks.')
if __name__=='__main__':main()
