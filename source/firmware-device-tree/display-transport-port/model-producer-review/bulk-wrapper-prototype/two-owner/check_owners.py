#!/usr/bin/env python3
"""Fixed bulk/default owners; native defaults routing and state stay unbound."""
from pathlib import Path
import hashlib,importlib.util,io,json,re,struct,subprocess,tempfile
from elftools.elf.elffile import ELFFile
from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB,CS_MODE_MCLASS
from unicorn.arm_const import *
HERE=Path(__file__).resolve().parent
s=importlib.util.spec_from_file_location('frozen_bulk_fixture',HERE.parent/'check_wrapper.py');bulk=importlib.util.module_from_spec(s);s.loader.exec_module(bulk)
CORE=bulk.CORE;SCALAR=bulk.SCALAR;VENEER=bulk.VENEER;STATE=bulk.STATE;OUTER=bulk.OUTER;STOP=bulk.STOP;DEFAULT=0x83b29e;ENTRY=bulk.ENTRY;BIAS=bulk.BIAS;REGS=bulk.REGS
commands=[]
def sha(b):return hashlib.sha256(b).hexdigest()
def run(args):
 args=list(map(str,args));commands.append(args);p=subprocess.run(args,capture_output=True,text=True,timeout=60);assert not p.returncode,p.stdout+p.stderr;return p.stdout
class Machine(bulk.Machine):
 def __init__(self,*args):
  super().__init__(*args);self.owner='bulk';self.boundary=None;self.helper_calls=[]
  # Only standalone scalar12 remains routed. Historical scalar0 is untouched.
  assert bytes(self.c.mem_read(0x83ae10,8))==self.raw[0x83ae10-BIAS:0x83ae18-BIAS]
  for i in self.md.disasm(self.raw[0x83ae10-BIAS:0x83ae18-BIAS],0x83ae10):self.ins[i.address]=i
 def code(self,c,a,n,u):
  if a in (0x82c7c2,0x83b6d4,0x83b32a,0x83adf4):
   assert self.phase in ('original','wrapper')and not self.critical and c.reg_read(UC_ARM_REG_PRIMASK)==self.prior
   self.boundary=a;self.paused=True;c.emu_stop();return
  if DEFAULT<=a<0x83b2c8 and a not in self.ins:self.ins[a]=next(self.md.disasm(bytes(c.mem_read(a,4)),a))
  before=len(self.events);super().code(c,a,n,u)
  if len(self.events)>before and self.events[-1][:2]in (['begin','bulk'],['commit','bulk']):self.events[-1][1]=self.owner
 def observe_boundary(self):
  if self.boundary==0x82c7c2:super().notification();return
  c=self.c;address=self.boundary;context=c.context_save();ret=c.reg_read(UC_ARM_REG_LR);args=[c.reg_read(r)for r in REGS[:4]];r12=c.reg_read(UC_ARM_REG_R12);before=self.state();stack=(c.reg_read(UC_ARM_REG_SP)-0x40)&~7
  stable=self.core('pwn_cfg_read_begin',STATE,stack=stack)
  if self.phase=='wrapper':assert stable==0
  c.context_restore(context);self.critical=False;self.helper_calls.append([hex(address),args,r12]);self.events.append(['opaque_init',hex(address),stable,list(before)])
  if self.clobber:
   k=(0x83b6d4,0x83b32a,0x83adf4).index(address)+1
   for r,v in zip(REGS[:4],[0x10000000*k+j for j in range(1,5)]):c.reg_write(r,v)
   c.reg_write(UC_ARM_REG_R12,0x10000000*k+0x1212);c.reg_write(UC_ARM_REG_LR,0x2468ace0);c.reg_write(UC_ARM_REG_APSR,0x90000000)
  c.reg_write(UC_ARM_REG_PC,ret)
 def invoke_owner(self,owner,record,flags,sp_mod,page,original=False):
  c=self.c;self.owner=owner;self.phase='original'if original else'wrapper';self.stack=0x203000+sp_mod;self.low_sp=self.stack;self.events=[];self.native_writes=[];self.handles=[];self.notifications=[];self.helper_calls=[];self.critical=False;self.boundary=None
  c.mem_write(ENTRY,self.raw[ENTRY-BIAS:ENTRY-BIAS+2]);self.ins.pop(ENTRY,None)
  if not original and owner=='bulk':c.mem_write(ENTRY,bulk.b16(ENTRY,0x83a854))
  c.mem_write(0x83b2a6,struct.pack('<H',0x2100|page));self.ins.pop(0x83b2a6,None)
  if original:
   c.mem_write(0x83ae1e,self.raw[0x83ae1e-BIAS:0x83ae24-BIAS])
   for i in self.md.disasm(self.raw[0x83ae1e-BIAS:0x83ae24-BIAS],0x83ae1e):self.ins[i.address]=i
  c.mem_write(0x202000,record);c.mem_write(self.stack-224,b'\x7c'*32);c.mem_write(self.stack,b'\xa6'*32)
  config=bytes([1,1,3,6,12,1,0,0])+struct.pack('<I',0x845e61)+bytes([0,1])+struct.pack('<HH',480,1200)+bytes(6);c.mem_write(0x20dbc0,config)
  for k,r in enumerate(REGS):c.reg_write(r,0xa5000000+k)
  c.reg_write(UC_ARM_REG_R0,0x202000);c.reg_write(UC_ARM_REG_SP,self.stack);c.reg_write(UC_ARM_REG_LR,STOP|1);c.reg_write(UC_ARM_REG_APSR,flags);c.reg_write(UC_ARM_REG_PRIMASK,self.prior)
  entry=ENTRY if owner=='bulk'else DEFAULT if original else self.symbols['pwn_cfg_defaults_write'];scalar_span=bytes(c.mem_read(0x83a844,16));native_bulk=bytes(c.mem_read(ENTRY+2,74));native_default=bytes(c.mem_read(DEFAULT,42));start=entry|1
  while True:
   try:c.emu_start(start,STOP,count=10000)
   except Exception as error:raise AssertionError((owner,self.scenario,original,hex(c.reg_read(UC_ARM_REG_PC)),[hex(c.reg_read(r))for r in REGS],self.events[-8:]))from error
   if not self.paused:break
   self.paused=False;self.observe_boundary();start=c.reg_read(UC_ARM_REG_PC)|1
  assert c.reg_read(UC_ARM_REG_PC)==STOP and c.reg_read(UC_ARM_REG_SP)==self.stack and c.reg_read(UC_ARM_REG_PRIMASK)==self.prior and not self.critical
  assert bytes(c.mem_read(self.stack-224,32))==b'\x7c'*32 and bytes(c.mem_read(self.stack,32))==b'\xa6'*32
  assert bytes(c.mem_read(STATE-4,4))==b'\x5a'*4 and bytes(c.mem_read(STATE+8,4))==b'\x5a'*4
  assert bytes(c.mem_read(0x83a844,16))==scalar_span and bytes(c.mem_read(ENTRY+2,74))==native_bulk and bytes(c.mem_read(DEFAULT,42))==native_default
  assert len(self.notifications)==1 and len(self.native_writes)==(9 if owner=='bulk'else 8)
  assert [int(x[0],16)for x in self.helper_calls]==([]if owner=='bulk'else[0x83b6d4,0x83b32a,0x83adf4])
  return dict(registers=[c.reg_read(r)for r in REGS],apsr=c.reg_read(UC_ARM_REG_APSR),config=bytes(c.mem_read(0x20dbc0,24)).hex(),stores=self.native_writes,notification_args=self.notifications[0]['args'],notification_r12=self.notifications[0]['r12'],helper_calls=self.helper_calls)
def main():
 raw=bulk.f.ORIGINAL.read_bytes();assert sha(raw)==bulk.f.PIN;ram,boot,_=bulk.f.stock.initialize(raw);core=CORE/'build/config-revision-m0.o';scalar=SCALAR/'build/scalar-wrappers.o'
 assert sha(core.read_bytes())=='411e2576a319cfe58b6ab56101edefbc5bac0085dbaf4510efdff1aaf222c7b9';assert sha(scalar.read_bytes())=='c1827b823970a0eceba668788b3522ac80289a5ee5eb49b30d2dff50f3888074'
 md=Cs(CS_ARCH_ARM,CS_MODE_THUMB|CS_MODE_MCLASS);call=next(md.disasm(raw[0x8272b0-BIAS:0x8272b4-BIAS],0x8272b0));assert call.mnemonic=='bl'and call.op_str=='#0x83b29e'
 assert abs(0x83a854-(DEFAULT+4))>2048
 build=HERE/'build';build.mkdir(exist_ok=True);obj=build/'owner-wrappers.o';combined=build/'owners-and-core.o';flags=['/usr/bin/clang','--target=arm-none-eabi','-mcpu=cortex-m0plus','-mthumb','-c'];run([*flags,'-DPWNRING_SELECT_STOCK17_TWO_OWNER_CONFIG_ABI=1',HERE/'owner_wrappers.S','-o',obj]);run([bulk.LLD,'-r',obj,core,'-o',combined]);ow=bulk.audit.audit(obj);oc=bulk.audit.audit(combined);assert oc['undefined']==[bulk.STATE_SYMBOL]
 with tempfile.TemporaryDirectory(prefix='r11c-two-owner-',dir='/tmp')as tmp:
  t=Path(tmp);v=t/'veneer.o';run([*flags,VENEER/'redirect.S','-o',v]);ld=t/'fixture.ld'
  layout='ENTRY(pwn_cfg_bulk_write)\nUNBOUND_pwn_cfg_revision_state = 0x201000;\nUNBOUND_scalar0_mutation = pwn_cfg_scalar0_write;\nUNBOUND_scalar12_mutation = pwn_cfg_scalar12_write;\nSECTIONS { .redirect0 0x83ae10 : { *(.redirect0) } .redirect12 0x83ae1e : { *(.redirect12) } .scalar_veneer0 0x83a844 : { *(.trampoline0) } .scalar_veneer12 0x83a84c : { *(.trampoline12) } .bulk_veneer 0x83a854 : { *(.text.pwn_cfg_bulk_veneer) } .bulk_proxy 0x83a85c : { *(.text.pwn_cfg_bulk_original_proxy) } .owners 0x880000 : { *(.text.pwn_cfg_owner_wrappers) } .scalar_wrappers 0x880100 : { *(.text.pwn_cfg_scalar_wrappers) } .core : { *(.text*) *(.rodata*) } /DISCARD/ : { *(.ARM.exidx*) *(.ARM.extab*) } }\nASSERT(ADDR(.bulk_proxy)==0x83a85c && SIZEOF(.bulk_proxy)==4,"fixed proxy")\n'
  layout=layout.replace('.redirect0 0x83ae10 : { *(.redirect0) } ','').replace('/DISCARD/ : {','/DISCARD/ : { *(.redirect0)')
  ld.write_text(layout);elf_path=t/'fixture.elf';run([bulk.LLD,'-T',ld,obj,core,scalar,v,'-o',elf_path]);elf_bytes=elf_path.read_bytes();elf=ELFFile(io.BytesIO(elf_bytes));assert elf.get_section_by_name('.redirect0')is None;cases=[]
  records=[]
  for values in [(1,1,2,1,8,30,20,45),(2,2,0,0,0,0,0,0),(0,0,255,2,22,0,1,0)]:
   r=bytearray(16)
   for off,value in zip((2,3,4,6,7,8,9,10),values):r[off]=value
   records.append(bytes(r))
  for owner in ('bulk','defaults'):
   for j,scenario in enumerate(('ready','outer','uninitialized','sticky','mid_failure')):
    for sp_mod in (0,4):
     for prior in (0,1):
      m=Machine(raw,ram,boot,elf,prior);baseline=Machine(raw,ram,boot,elf,prior);m.scenario=baseline.scenario=scenario;m.clobber=baseline.clobber=bool((j+prior)%2);outer=None
      if scenario in ('ready','outer','mid_failure'):assert m.core('pwn_cfg_boot_init',STATE)
      if scenario=='outer':assert m.core('pwn_cfg_write_begin',STATE,OUTER);outer=m.writer(OUTER)
      if scenario=='sticky':m.c.mem_write(STATE,struct.pack('<IHH',0xfffffffe,0,0));assert not m.core('pwn_cfg_write_begin',STATE,OUTER)
      record=records[(j+sp_mod//4+prior)%3];entry_flags=(0,0x60000000,0x90000000,0xf0000000)[(j+prior)%4];page=1 if(j+prior)%2 else 3
      expected=baseline.invoke_owner(owner,record,entry_flags,sp_mod,page,True);actual=m.invoke_owner(owner,record,entry_flags,sp_mod,page);assert actual==expected
      assert actual['registers'][-1]!=STOP|1 and actual['registers'][4:12]==[0xa5000000+k for k in range(4,12)]
      assert m.events[0][:2]==['begin',owner]and len(m.handles)==1 and m.handles[0][1]%8==0
      final=max(i for i,e in enumerate(m.events)if e[0]in('native_store','opaque_init'));commits=[i for i,e in enumerate(m.events)if e[:2]==['commit',owner]];assert bool(commits)==(scenario in('ready','outer','mid_failure'))
      if commits:assert commits[0]>final
      expected_state={'ready':(2,0,1),'outer':(2,1,3),'uninitialized':(0,0,0),'sticky':(0xffffffff,0,0),'mid_failure':(0xffffffff,0xffff,0xffff)}[scenario];assert m.state()==expected_state
      depth=m.stack-m.low_sp;assert depth<=84
      if outer:assert m.core('pwn_cfg_read_begin',STATE)==0 and m.core('pwn_cfg_write_commit',STATE,*outer)and m.core('pwn_cfg_read_begin',STATE)==2
      cases.append(dict(owner=owner,scenario=scenario,incoming_sp_mod8=sp_mod,prior_primask=prior,page_default=page,post_body_lr=hex(actual['registers'][-1]),notification_clobbers=m.clobber,native_observables_equal=True,events=m.events,state_after=list(expected_state),known_stack_depth=depth,passed=True))
  repeats=[]
  for page in(3,1):
   m=Machine(raw,ram,boot,elf,0);assert m.core('pwn_cfg_boot_init',STATE)
   m.invoke_owner('defaults',records[0],0,0,page);first=m.state();m.invoke_owner('defaults',records[0],0,0,page);second=m.state();assert first==(2,0,1)and second==(3,0,1)
   repeats.append(dict(default_page=page,first_state=list(first),second_state=list(second),does_not_reset_core=True))
  neg=subprocess.run([*flags,str(HERE/'owner_wrappers.S'),'-o',str(t/'unselected.o')],capture_output=True,text=True);assert neg.returncode and' Select only'in' '+neg.stderr
  missing=t/'missing.ld';missing.write_text(layout.replace('UNBOUND_pwn_cfg_revision_state = 0x201000;\n',''));bad=subprocess.run([str(bulk.LLD),'-T',str(missing),str(obj),str(core),str(scalar),str(v),'-o',str(t/'missing.elf')],capture_output=True,text=True);assert bad.returncode and bulk.STATE_SYMBOL in bad.stderr
  sections={s.name:int(s['sh_size'])for s in elf.iter_sections()if int(s['sh_flags'])&2 and int(s['sh_size'])}
  inputs=[HERE/'owner_wrappers.S',Path(__file__),HERE.parent/'check_wrapper.py',core,scalar,bulk.BASE/'scalar-entry-redirect-review/transaction-owner-coverage/RE-STATE.md',HERE.parent/'checkpoint.json']
  r=dict(stock_sha256=bulk.f.PIN,source_hashes={str(p):sha(p.read_bytes())for p in inputs},object_audit=ow,combined_audit=oc,object_sha256=sha(obj.read_bytes()),combined_object_sha256=sha(combined.read_bytes()),diagnostic_elf_sha256=sha(elf_bytes),linked_sections=sections,cases=cases,main_cases=len(cases),main_native_executions=len(cases)*2,defaults_repeat_cases=repeats,known_stack_max=max(x['known_stack_depth']for x in cases),state_unbound=True,scalar0_route_disabled=True,standalone_scalar12_route_retained=True,default_entry_unchanged=True,default_wrapper_call_route_installed=False,observed_default_callsite=dict(address='8272b0',original_bytes=call.bytes.hex(),target='83b29e'),default_b16_to_callback_f_reachable=False,selection_guard_rejected=True,unbound_state_link_rejected=True,original_bodies_not_cloned=True,allocation=False,core_changed=False,canonical_changes=False,privileged_fixture_only=True,opaque_helpers_modeled=True,device_calls=0,flash_ready=False)
  (HERE/'checks.json').write_text(json.dumps(r,indent=2)+'\n');normalized=[[re.sub(r'/tmp/r11c-two-owner-[^/]+','${FIXTURE_TMP}',a)for a in command]for command in commands];(HERE/'commands.json').write_text(json.dumps(normalized,indent=2)+'\n')
 print('PASS40 fixed-owner cases/80 native executions +2 repeated-default cases; sections',sections,';known stack',r['known_stack_max'])
if __name__=='__main__':main()
