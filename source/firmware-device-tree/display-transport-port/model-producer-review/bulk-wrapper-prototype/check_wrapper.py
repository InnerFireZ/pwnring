#!/usr/bin/env python3
"""Real bulk/core/scalar prototype; state and callback slots remain conditional."""
from pathlib import Path
import hashlib,importlib.util,io,json,re,struct,subprocess,tempfile
from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB,CS_MODE_MCLASS
from elftools.elf.elffile import ELFFile
from unicorn import UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE
from unicorn.arm_const import *
HERE=Path(__file__).resolve().parent;BASE=HERE.parents[2];ROOT=BASE.parents[1]
CORE=HERE.parent/'config-revision-core';SCALAR=BASE/'scalar-entry-redirect-review/wrappers';VENEER=SCALAR.parent/'r1-scratch'
STATE=0x201000;OUTER=0x201100;PROBE=0x201200;STOP=0x900000;BIAS=0x825fb0;ENTRY=0x83ae8e
STATE_SYMBOL='UNBOUND_pwn_cfg_revision_state';LLD=ROOT/'analysis/hid-project/tools/lld/usr/lib/llvm-21/bin/ld.lld'
s=importlib.util.spec_from_file_location('bulk_fixture',HERE.parents[1]/'check_native_transport.py');f=importlib.util.module_from_spec(s);s.loader.exec_module(f)
s=importlib.util.spec_from_file_location('scalar_existing_proof',SCALAR/'check_wrappers.py');scalar=importlib.util.module_from_spec(s);s.loader.exec_module(scalar)
s=importlib.util.spec_from_file_location('bulk_audit',BASE/'runtime-port/notify-binding/check_notify_binding.py');audit=importlib.util.module_from_spec(s);s.loader.exec_module(audit)
APIS=['pwn_cfg_boot_init','pwn_cfg_write_begin','pwn_cfg_write_commit','pwn_cfg_read_begin','pwn_cfg_read_valid']
REGS=[UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_R2,UC_ARM_REG_R3,UC_ARM_REG_R4,UC_ARM_REG_R5,UC_ARM_REG_R6,UC_ARM_REG_R7,UC_ARM_REG_R8,UC_ARM_REG_R9,UC_ARM_REG_R10,UC_ARM_REG_R11,UC_ARM_REG_R12,UC_ARM_REG_SP,UC_ARM_REG_LR]
commands=[]
def sha(b):return hashlib.sha256(b).hexdigest()
def run(args):
 args=list(map(str,args));commands.append(args);p=subprocess.run(args,capture_output=True,text=True,timeout=60);assert not p.returncode,p.stdout+p.stderr;return p.stdout
def b16(a,t):
 off=t-a-4;assert not off&1 and -2048<=off<=2046;return struct.pack('<H',0xe000|((off>>1)&0x7ff))

class Machine:
 def __init__(self,raw,ram,boot,elf,prior):
  self.c=f.stock.setup(raw,ram,boot);c=self.c;c.mem_map(0x880000,0x10000);c.mem_map(STOP,0x1000)
  self.raw=raw;self.symbols={x.name:int(x['st_value']) for x in elf.get_section_by_name('.symtab').iter_symbols()if x.name};self.ins={};md=Cs(CS_ARCH_ARM,CS_MODE_THUMB|CS_MODE_MCLASS);md.detail=True
  symbols=list(elf.get_section_by_name('.symtab').iter_symbols())
  for ix,section in enumerate(elf.iter_sections()):
   if not int(section['sh_flags'])&2 or not int(section['sh_size']) or section['sh_type']=='SHT_NOBITS':continue
   c.mem_write(int(section['sh_addr']),section.data())
   if not int(section['sh_flags'])&4:continue
   marks=sorted({((int(x['st_value'])&~1)-int(section['sh_addr']),x.name.split('.')[0])for x in symbols if x['st_shndx']==ix and x.name.startswith(('$t','$d'))})
   for k,(off,kind) in enumerate(marks):
    end=marks[k+1][0]if k+1<len(marks)else int(section['sh_size'])
    if kind=='$t':
     for i in md.disasm(section.data()[off:end],int(section['sh_addr'])+off):self.ins[i.address]=i
  self.md=md;self.prior=prior;self.phase='prepare';self.critical=False;self.stack=0x20f000;self.low_sp=self.stack;self.events=[];self.native_writes=[];self.handles=[];self.paused=False;self.notifications=[];self.scenario='ready';self.clobber=False
  c.reg_write(UC_ARM_REG_CONTROL,0);c.reg_write(UC_ARM_REG_PRIMASK,prior);c.mem_write(STATE-4,b'\x5a'*16);c.mem_write(STATE,bytes(8));c.mem_write(OUTER-4,b'\x6b'*16)
  c.hook_add(UC_HOOK_CODE,self.code);c.hook_add(UC_HOOK_MEM_READ,self.read);c.hook_add(UC_HOOK_MEM_WRITE,self.write)
 def state(self):return struct.unpack('<IHH',self.c.mem_read(STATE,8))
 def writer(self,a):return struct.unpack('<II',self.c.mem_read(a,8))
 def code(self,c,a,n,u):
  if a==STOP:c.emu_stop();return
  if a==0x82c7c2:
   assert self.phase in ('original','wrapper') and not self.critical and c.reg_read(UC_ARM_REG_PRIMASK)==self.prior
   self.paused=True;c.emu_stop();return
  if a not in self.ins:
   assert any(x<=a<z for x,z in [(ENTRY,0x83aeda),(0x83ae10,0x83ae18),(0x83ae1e,0x83ae24),(0x83ae2a,0x83ae5c),(0x83adf8,0x83ae0a)]),hex(a)
   self.ins[a]=next(self.md.disasm(bytes(c.mem_read(a,4)),a))
  i=self.ins[a]
  if self.phase in ('original','wrapper'):self.low_sp=min(self.low_sp,c.reg_read(UC_ARM_REG_SP))
  if i.mnemonic=='cpsid':self.critical=True
  if i.mnemonic=='msr' and 'primask' in i.op_str:self.critical=False
  if self.phase=='wrapper' and a in (self.symbols['pwn_cfg_write_begin']&~1,self.symbols['pwn_cfg_write_commit']&~1):
   assert c.reg_read(UC_ARM_REG_SP)%8==0 and c.reg_read(UC_ARM_REG_R0)==STATE
   lr=c.reg_read(UC_ARM_REG_LR)&~1;bs=self.symbols['pwn_cfg_bulk_write']&~1;caller='bulk'if bs<=lr<bs+0x100 else'scalar'
   # Bulk code is under0x100; scalar section is placed beyond this interval.
   if a==self.symbols['pwn_cfg_write_begin']&~1:
    handle=c.reg_read(UC_ARM_REG_R1);assert handle==c.reg_read(UC_ARM_REG_SP);self.handles.append([caller,handle]);self.events.append(['begin',caller,handle])
   else:self.events.append(['commit',caller,*self.writer(c.reg_read(UC_ARM_REG_SP))])
  if a==0x83ae90 and self.phase=='wrapper':
   assert self.events and self.events[0][:2]==['begin','bulk'];self.events.append(['native_body'])
 def read(self,c,access,a,n,v,u):
  if STATE<=a and a+n<=STATE+8:assert self.critical and c.reg_read(UC_ARM_REG_PRIMASK)==1
 def write(self,c,access,a,n,v,u):
  if STATE<=a and a+n<=STATE+8:assert self.critical and c.reg_read(UC_ARM_REG_PRIMASK)==1;return
  if 0x20dbc0<=a<0x20dbd8 and self.phase in ('wrapper','original'):
   assert not self.critical and c.reg_read(UC_ARM_REG_PRIMASK)==self.prior
   self.native_writes.append([hex(a),n,v]);self.events.append(['native_store',hex(c.reg_read(UC_ARM_REG_PC)),hex(a),n,v])
 def core(self,name,*args,stack=0x20f000):
  old_phase=self.phase;self.phase='prepare';self.critical=False
  for r,v in zip(REGS[:4],list(args)+[0]*(4-len(args))):self.c.reg_write(r,v)
  self.c.reg_write(UC_ARM_REG_SP,stack);self.c.reg_write(UC_ARM_REG_LR,STOP|1)
  self.c.emu_start(self.symbols[name],STOP,count=1000)
  assert self.c.reg_read(UC_ARM_REG_PC)==STOP and self.c.reg_read(UC_ARM_REG_SP)==stack and self.c.reg_read(UC_ARM_REG_PRIMASK)==self.prior and not self.critical
  result=self.c.reg_read(UC_ARM_REG_R0);self.phase=old_phase;return result
 def notification(self):
  c=self.c;context=c.context_save();ret=c.reg_read(UC_ARM_REG_LR);args=[c.reg_read(r)for r in REGS[:4]];r12=c.reg_read(UC_ARM_REG_R12);stack=(c.reg_read(UC_ARM_REG_SP)-0x40)&~7
  cfg=bytes(c.mem_read(0x20dbc0,18)).hex();before=self.state();stable=self.core('pwn_cfg_read_begin',STATE,stack=stack)
  if self.phase=='wrapper':assert stable==0
  if self.scenario=='mid_failure' and self.phase=='wrapper':
   for k in range(18):
    if not self.core('pwn_cfg_write_begin',STATE,PROBE+8*k,stack=stack):break
   else:raise AssertionError('ticket overflow not reached')
   assert self.state()[0]==0xffffffff
  after=self.state();c.context_restore(context);self.critical=False
  row=dict(args=args,r12=r12,state_before=list(before),stable_read=stable,state_after=list(after),config_before_final_stores=cfg);self.notifications.append(row);self.events.append(['notification',stable,list(before),list(after)])
  if self.clobber:
   for r,v in zip(REGS[:4],[0xc0ffee11,0xbada0001,0xbada0002,0xbada0003]):c.reg_write(r,v)
   c.reg_write(UC_ARM_REG_R12,0x55667788);c.reg_write(UC_ARM_REG_LR,0x12345678);c.reg_write(UC_ARM_REG_APSR,0xa0000000)
  c.reg_write(UC_ARM_REG_PC,ret)
 def invoke(self,record,flags,sp_mod,original=False):
  c=self.c;self.phase='original'if original else'wrapper'
  self.stack=0x203000+sp_mod;self.low_sp=self.stack;self.events=[];self.native_writes=[];self.handles=[];self.notifications=[];self.critical=False
  if original:
   for a,n in ((ENTRY,2),(0x83ae10,8),(0x83ae1e,6)):
    c.mem_write(a,self.raw[a-BIAS:a-BIAS+n])
    for i in self.md.disasm(self.raw[a-BIAS:a-BIAS+n],a):self.ins[i.address]=i
  else:c.mem_write(ENTRY,b16(ENTRY,0x83a854));self.ins.pop(ENTRY,None)
  c.mem_write(0x202000,record);c.mem_write(self.stack-224,b'\x7c'*32);c.mem_write(self.stack,b'\xa6'*32)
  config=bytes([1,1,3,6,12,1,0,0])+struct.pack('<I',0x845e61)+bytes([0,1])+struct.pack('<HH',480,1200)+bytes(6);c.mem_write(0x20dbc0,config)
  for k,r in enumerate(REGS):c.reg_write(r,0xa5000000+k)
  c.reg_write(UC_ARM_REG_R0,0x202000);c.reg_write(UC_ARM_REG_SP,self.stack);c.reg_write(UC_ARM_REG_LR,STOP|1);c.reg_write(UC_ARM_REG_APSR,flags);c.reg_write(UC_ARM_REG_PRIMASK,self.prior)
  scalar_veneers=bytes(c.mem_read(0x83a844,16));body=bytes(c.mem_read(ENTRY+2,74));start=ENTRY|1
  while True:
   c.emu_start(start,STOP,count=10000)
   if not self.paused:break
   self.paused=False;self.notification();start=c.reg_read(UC_ARM_REG_PC)|1
  assert c.reg_read(UC_ARM_REG_PC)==STOP and c.reg_read(UC_ARM_REG_SP)==self.stack and c.reg_read(UC_ARM_REG_PRIMASK)==self.prior and not self.critical
  assert bytes(c.mem_read(self.stack-224,32))==b'\x7c'*32 and bytes(c.mem_read(self.stack,32))==b'\xa6'*32
  assert bytes(c.mem_read(STATE-4,4))==b'\x5a'*4 and bytes(c.mem_read(STATE+8,4))==b'\x5a'*4
  assert bytes(c.mem_read(0x83a844,16))==scalar_veneers and bytes(c.mem_read(ENTRY+2,74))==body and bytes(c.mem_read(0x202000,16))==record
  assert len(self.notifications)==1 and self.notifications[0]['args'][0]==17 and len(self.native_writes)==9
  return dict(registers=[c.reg_read(r)for r in REGS],apsr=c.reg_read(UC_ARM_REG_APSR),config=bytes(c.mem_read(0x20dbc0,24)).hex(),stores=self.native_writes,notification_args=self.notifications[0]['args'],notification_r12=self.notifications[0]['r12'])

def main():
 raw=f.ORIGINAL.read_bytes();assert sha(raw)==f.PIN and raw[ENTRY-BIAS:ENTRY-BIAS+2].hex()=='10b5';ram,boot,_=f.stock.initialize(raw)
 core_obj=CORE/'build/config-revision-m0.o';scalar_obj=SCALAR/'build/scalar-wrappers.o'
 assert sha(core_obj.read_bytes())=='411e2576a319cfe58b6ab56101edefbc5bac0085dbaf4510efdff1aaf222c7b9'
 assert sha(scalar_obj.read_bytes())=='c1827b823970a0eceba668788b3522ac80289a5ee5eb49b30d2dff50f3888074'
 build=HERE/'build';build.mkdir(exist_ok=True);obj=build/'bulk-wrapper.o';combined=build/'bulk-and-core.o';flags=['/usr/bin/clang','--target=arm-none-eabi','-mcpu=cortex-m0plus','-mthumb','-c']
 run([*flags,'-DPWNRING_SELECT_STOCK17_BULK_CONFIG_ABI=1',HERE/'bulk_wrapper.S','-o',obj]);run([LLD,'-r',obj,core_obj,'-o',combined])
 ow=audit.audit(obj);oc=audit.audit(combined);assert oc['undefined']==[STATE_SYMBOL]
 with tempfile.TemporaryDirectory(prefix='r11c-bulk-wrapper-',dir='/tmp')as tmp:
  t=Path(tmp);vobj=t/'scalar-veneers.o';run([*flags,VENEER/'redirect.S','-o',vobj])
  script=t/'fixture.ld';script_text='ENTRY(pwn_cfg_bulk_write)\nUNBOUND_scalar0_mutation = pwn_cfg_scalar0_write;\nUNBOUND_scalar12_mutation = pwn_cfg_scalar12_write;\nSECTIONS { .redirect0 0x83ae10 : { *(.redirect0) } .redirect12 0x83ae1e : { *(.redirect12) } .scalar_veneer0 0x83a844 : { *(.trampoline0) } .scalar_veneer12 0x83a84c : { *(.trampoline12) } .bulk_veneer 0x83a854 : { *(.text.pwn_cfg_bulk_veneer) } .bulk_proxy 0x83a85c : { *(.text.pwn_cfg_bulk_original_proxy) } .bulk_wrapper 0x880000 : { *(.text.pwn_cfg_bulk_write) } .scalar_wrappers 0x880100 : { *(.text.pwn_cfg_scalar_wrappers) } .core : { *(.text*) *(.rodata*) } /DISCARD/ : { *(.ARM.exidx*) *(.ARM.extab*) } }\nASSERT(ADDR(.bulk_proxy)==0x83a85c && SIZEOF(.bulk_proxy)==4,"fixed original-body proxy slot")\nASSERT(ADDR(.bulk_veneer)>=0x83a854 && SIZEOF(.bulk_veneer)==8,"preserve scalar veneers")\n'
  script.write_text(script_text);target=t/'unbound.elf';negative=subprocess.run([str(LLD),'-T',str(script),str(obj),str(core_obj),str(scalar_obj),str(vobj),'-o',str(target)],capture_output=True,text=True);assert negative.returncode and STATE_SYMBOL in negative.stderr
  script.write_text(STATE_SYMBOL+' = 0x201000;\n'+script_text);target=t/'fixture.elf';run([LLD,'-T',script,obj,core_obj,scalar_obj,vobj,'-o',target]);elf_bytes=target.read_bytes();elf=ELFFile(io.BytesIO(elf_bytes));probe=Machine(raw,ram,boot,elf,0)
  assert bytes(probe.c.mem_read(0x83a85c,4)).hex()=='10b517e3'
  branch=next(Cs(CS_ARCH_ARM,CS_MODE_THUMB).disasm(bytes(probe.c.mem_read(0x83a85e,2)),0x83a85e));assert branch.mnemonic=='b'and branch.op_str=='#0x83ae90'
  rejected=subprocess.run([*flags,str(HERE/'bulk_wrapper.S'),'-o',str(t/'unselected.o')],capture_output=True,text=True);assert rejected.returncode and 'Select only with exact stock17' in rejected.stderr
  shifted=t/'shifted.ld';shifted.write_text(script.read_text().replace('.bulk_proxy 0x83a85c','.bulk_proxy 0x83a860'));bad=subprocess.run([str(LLD),'-T',str(shifted),str(obj),str(core_obj),str(scalar_obj),str(vobj),'-o',str(t/'shifted.elf')],capture_output=True,text=True);assert bad.returncode and 'fixed original-body proxy slot' in bad.stderr
  records=[]
  for values in [(1,1,2,1,8,30,20,45),(2,2,0,0,0,0,0,0),(0,0,255,2,22,0,1,0)]:
   r=bytearray(16)
   for off,value in zip((2,3,4,6,7,8,9,10),values):r[off]=value
   records.append(bytes(r))
  cases=[]
  for j,scenario in enumerate(('ready','outer','uninitialized','sticky','mid_failure')):
   for sp_mod in (0,4):
    for prior in (0,1):
     m=Machine(raw,ram,boot,elf,prior);baseline=Machine(raw,ram,boot,elf,prior);m.scenario=baseline.scenario=scenario;m.clobber=baseline.clobber=bool((j+prior)%2);outer=None
     if scenario in ('ready','outer','mid_failure'):assert m.core('pwn_cfg_boot_init',STATE)==1
     if scenario=='outer':assert m.core('pwn_cfg_write_begin',STATE,OUTER)==1;outer=m.writer(OUTER)
     if scenario=='sticky':
      m.c.mem_write(STATE,struct.pack('<IHH',0xfffffffe,0,0));assert not m.core('pwn_cfg_write_begin',STATE,OUTER)
     record=records[(j+sp_mod//4+prior)%3];flags=(0,0x60000000,0x90000000,0xf0000000)[(j+prior)%4]
     expected=baseline.invoke(record,flags,sp_mod,True);actual=m.invoke(record,flags,sp_mod);assert actual==expected
     assert actual['registers'][-1]!=(STOP|1) and actual['registers'][4:12]==[0xa5000000+k for k in range(4,12)]
     kinds=[e[:2]for e in m.events];assert kinds[0]==['begin','bulk']
     bulk_commits=[i for i,e in enumerate(m.events)if e[:2]==['commit','bulk']];last_store=max(i for i,e in enumerate(m.events)if e[0]=='native_store');notification=next(i for i,e in enumerate(m.events)if e[0]=='notification')
     assert notification<last_store and m.events[last_store][1]=='0x83aed6'
     tracked=scenario in ('ready','outer','mid_failure');assert bool(bulk_commits)==tracked
     if bulk_commits:assert bulk_commits[0]>last_store
     state=m.state();assert state=={'ready':(2,0,3),'outer':(2,1,7),'uninitialized':(0,0,0),'sticky':(0xffffffff,0,0),'mid_failure':(0xffffffff,0xfffd,0xffff)}[scenario],(scenario,state)
     assert len(m.handles)==2 and len({x[1]for x in m.handles})==2 and all(a%8==0 for _,a in m.handles)
     depth=m.stack-m.low_sp;assert depth<=140
     if outer:assert m.core('pwn_cfg_read_begin',STATE)==0 and m.core('pwn_cfg_write_commit',STATE,*outer)==1 and m.core('pwn_cfg_read_begin',STATE)==2
     cases.append(dict(scenario=scenario,incoming_sp_mod8=sp_mod,prior_primask=prior,notification_clobbers_callers=m.clobber,record=record.hex(),return_observables_equal=True,post_body_lr=hex(actual['registers'][-1]),state_after=list(state),early_notification=m.notifications[0],events=m.events,private_handles=m.handles,known_stack_depth=depth,passed=True))
  sections={x.name:int(x['sh_size'])for x in elf.iter_sections()if int(x['sh_flags'])&2 and int(x['sh_size'])}
  frames={name:scalar.core_stack(elf,probe.ins,name)for name in ('pwn_cfg_write_begin','pwn_cfg_write_commit')};assert frames=={'pwn_cfg_write_begin':28,'pwn_cfg_write_commit':16}
  inputs=[HERE/'bulk_wrapper.S',Path(__file__),core_obj,scalar_obj,VENEER/'redirect.S',SCALAR/'checks.json',CORE/'checks.json',HERE.parent/'bulk-resume-review/resume-checks.json']
  result=dict(stock_sha256=f.PIN,source_hashes={str(p):sha(p.read_bytes())for p in inputs},object_audit=ow,combined_audit=oc,object_sha256=sha(obj.read_bytes()),combined_object_sha256=sha(combined.read_bytes()),diagnostic_elf_sha256=sha(elf_bytes),linked_sections=sections,cases=cases,compiled_wrapper_cases=len(cases),native_executions=len(cases)*2,known_observed_stack_max=max(x['known_stack_depth']for x in cases),core_stack_frames=frames,own_frame_max=56,private_writer_bytes=8,selection_guard_rejected=True,unbound_state_link_rejected=True,misplaced_proxy_link_rejected=True,conditional_slots=['83a854..83a85c bulk veneer','83a85c..83a860 original-body proxy'],existing_scalar_span_preserved='83a844..83a854',state_unbound=True,state_allocated=False,slot_occupied_by_name=True,allocation_performed=False,privileged_fixture_only=True,notification_body_modeled=True,actual_native_context_proved=False,core_modified=False,firmware_or_packing_changed=False,device_calls=0,flash_ready=False)
  (HERE/'checks.json').write_text(json.dumps(result,indent=2)+'\n')
  reproducible=[[re.sub(r'/tmp/r11c-bulk-wrapper-[^/]+','${FIXTURE_TMP}',a) for a in command]for command in commands]
  (HERE/'commands.json').write_text(json.dumps(reproducible,indent=2)+'\n')
 print('PASS20 bulk cases/40 native executions; state UNBOUND; sections',sections,';known stack',result['known_observed_stack_max'])
if __name__=='__main__':main()
