#!/usr/bin/env python3
"""Real scalar tracking wrappers with synthetic state/boot, no allocation."""
from pathlib import Path
import hashlib,importlib.util,io,json,struct,subprocess,tempfile
from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB,CS_MODE_MCLASS
from capstone.arm import ARM_REG_SP,ARM_OP_REG,ARM_OP_IMM
from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection
from unicorn import Uc,UC_ARCH_ARM,UC_MODE_THUMB,UC_MODE_MCLASS,UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE
from unicorn.arm_const import *
HERE=Path(__file__).resolve().parent;ROOT=HERE.parents[3];BASE=ROOT/'analysis/r11c-1304-stock'
CORE=BASE/'display-transport-port/model-producer-review/config-revision-core'
VENEER=HERE.parent/'r1-scratch';STATE=0x201000;OUTER=0x201100;STOP=0x900000;BIAS=0x825fb0
PIN='2d0f480efde36a17bdd1896020fff2a4f2b3105da72077b1d0b9664a29aaf1c2'
STATE_SYMBOL='UNBOUND_pwn_cfg_revision_state'
REGS=[UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_R2,UC_ARM_REG_R3,UC_ARM_REG_R4,UC_ARM_REG_R5,UC_ARM_REG_R6,UC_ARM_REG_R7,UC_ARM_REG_R8,UC_ARM_REG_R9,UC_ARM_REG_R10,UC_ARM_REG_R11,UC_ARM_REG_R12,UC_ARM_REG_SP,UC_ARM_REG_LR]
APIS=['pwn_cfg_boot_init','pwn_cfg_write_begin','pwn_cfg_write_commit','pwn_cfg_read_begin','pwn_cfg_read_valid']
commands=[]
def sha(b):return hashlib.sha256(b).hexdigest()
def run(args):
 args=list(map(str,args));commands.append(args);p=subprocess.run(args,capture_output=True,text=True,timeout=60)
 assert p.returncode==0,p.stdout+p.stderr
 return p.stdout
def core_stack(elf,instructions,name):
 symbol=next(s for s in elf.get_section_by_name('.symtab').iter_symbols() if s.name==name);a=int(symbol['st_value'])&~1;z=a+int(symbol['st_size']);todo=[(a,0)];seen=set();maximum=0
 while todo:
  pc,delta=todo.pop()
  if (pc,delta) in seen:continue
  seen.add((pc,delta));i=instructions[pc];assert a<=pc<z and i.mnemonic!='bl'
  after=delta
  if i.mnemonic=='push':after-=4*len(i.operands)
  elif i.mnemonic=='pop':after+=4*len(i.operands)
  elif ARM_REG_SP in i.regs_access()[1]:
   assert i.mnemonic in ('add','sub') and i.operands[0].type==ARM_OP_REG and i.operands[0].reg==ARM_REG_SP and i.operands[-1].type==ARM_OP_IMM
   after+=(1 if i.mnemonic=='add' else -1)*i.operands[-1].imm
  maximum=max(maximum,-after)
  if i.mnemonic=='bx' or i.mnemonic=='pop' and 'pc' in i.op_str:assert after==0;continue
  if i.mnemonic.startswith('b') and i.op_str.startswith('#'):
   todo.append((int(i.op_str[1:],16),after))
   if i.mnemonic!='b':todo.append((pc+i.size,after))
  else:todo.append((pc+i.size,after))
 return maximum

class Machine:
 def __init__(self,raw,elf,prior):
  self.c=Uc(UC_ARCH_ARM,UC_MODE_THUMB|UC_MODE_MCLASS);c=self.c
  c.mem_map(0x200000,0x20000);c.mem_map(0x820000,0x30000);c.mem_write(BIAS,raw);c.mem_map(0x880000,0x10000);c.mem_map(STOP,0x1000)
  self.symbols={s.name:int(s['st_value']) for s in elf.get_section_by_name('.symtab').iter_symbols() if s.name}
  symbols=list(elf.get_section_by_name('.symtab').iter_symbols());md=Cs(CS_ARCH_ARM,CS_MODE_THUMB|CS_MODE_MCLASS);md.detail=True;self.ins={}
  for ix,s in enumerate(elf.iter_sections()):
   if not int(s['sh_flags'])&2 or s['sh_type']=='SHT_NOBITS' or not int(s['sh_size']):continue
   c.mem_write(int(s['sh_addr']),s.data())
   if not int(s['sh_flags'])&4:continue
   marks=sorted({((int(x['st_value'])&~1)-int(s['sh_addr']),x.name.split('.')[0]) for x in symbols if x['st_shndx']==ix and x.name.startswith(('$t','$d'))})
   assert marks and marks[0][0]==0
   for k,(off,kind) in enumerate(marks):
    end=marks[k+1][0] if k+1<len(marks) else int(s['sh_size'])
    if kind=='$t':
     for i in md.disasm(s.data()[off:end],int(s['sh_addr'])+off):self.ins[i.address]=i
  self.raw=raw;self.prior=prior;self.phase='prepare';self.critical=False;self.stack=0x20f000;self.low_sp=self.stack;self.events=[];self.begin_handle=None;self.native_writes=0
  c.reg_write(UC_ARM_REG_PRIMASK,prior);c.mem_write(STATE-4,b'\x5a'*16);c.mem_write(STATE,bytes(8));c.mem_write(OUTER-4,b'\x6b'*16)
  c.hook_add(UC_HOOK_CODE,self.code);c.hook_add(UC_HOOK_MEM_READ,self.read);c.hook_add(UC_HOOK_MEM_WRITE,self.write)
 def put(self,a,v,n=4):self.c.mem_write(a,(v&((1<<(n*8))-1)).to_bytes(n,'little'))
 def state(self):return struct.unpack('<IHH',self.c.mem_read(STATE,8))
 def writer(self,a):return struct.unpack('<II',self.c.mem_read(a,8))
 def code(self,c,a,n,u):
  if a==STOP:c.emu_stop();return
  assert a in self.ins,hex(a)
  sp=c.reg_read(UC_ARM_REG_SP);self.low_sp=min(self.low_sp,sp);i=self.ins[a]
  if i.mnemonic=='cpsid':self.critical=True
  if i.mnemonic=='msr' and 'primask' in i.op_str:self.critical=False
  if self.phase=='wrapper' and a in (self.symbols['pwn_cfg_write_begin']&~1,self.symbols['pwn_cfg_write_commit']&~1):
   assert sp%8==0 and c.reg_read(UC_ARM_REG_R0)==STATE
   if a==self.symbols['pwn_cfg_write_begin']&~1:
    self.begin_handle=c.reg_read(UC_ARM_REG_R1);assert self.begin_handle==sp and not STATE-8<=sp<STATE+16 and not OUTER-8<=sp<OUTER+16
    self.events.append(['begin',sp])
   else:
    assert self.native_writes==1 and self.begin_handle==sp
    assert (c.reg_read(UC_ARM_REG_R1),c.reg_read(UC_ARM_REG_R2))==self.writer(sp)
    self.events.append(['commit',sp])
 def read(self,c,access,a,n,v,u):
  if STATE<=a and a+n<=STATE+8:assert c.reg_read(UC_ARM_REG_PRIMASK)==1 and self.critical
  elif 0x200000<=a<0x220000:assert self.stack-160<=a and a+n<=self.stack or OUTER<=a and a+n<=OUTER+8,(hex(a),n)
 def write(self,c,access,a,n,v,u):
  if STATE<=a and a+n<=STATE+8:assert c.reg_read(UC_ARM_REG_PRIMASK)==1 and self.critical;return
  if self.stack-160<=a and a+n<=self.stack:return
  if OUTER<=a and a+n<=OUTER+8:assert self.phase=='prepare';return
  if a in (0x20dbc0,0x20dbcc):
   assert n==1 and self.phase in ('wrapper','original') and c.reg_read(UC_ARM_REG_PRIMASK)==self.prior and not self.critical
   self.native_writes+=1
   if self.phase=='wrapper':
    assert self.begin_handle is not None and [x[0] for x in self.events]==['begin']
    future,packed=self.writer(self.begin_handle);state_now=self.state()
    if future:assert state_now[0]==future and state_now[1]&(packed&0xffff)
    else:assert state_now[0] in (0,0xffffffff)
    self.events.append(['native_write',a,future,packed,state_now])
   return
  raise AssertionError(('unexpected write',hex(a),n,self.phase))
 def core(self,name,*args):
  old_phase=self.phase;self.phase='prepare';self.stack=0x20f000
  for r,v in zip(REGS[:4],list(args)+[0]*(4-len(args))):self.c.reg_write(r,v)
  self.c.reg_write(UC_ARM_REG_SP,self.stack);self.c.reg_write(UC_ARM_REG_LR,STOP|1);self.critical=False
  self.c.emu_start(self.symbols[name],STOP,count=1000)
  assert self.c.reg_read(UC_ARM_REG_PC)==STOP and self.c.reg_read(UC_ARM_REG_SP)==self.stack and self.c.reg_read(UC_ARM_REG_PRIMASK)==self.prior and not self.critical
  self.phase=old_phase;return self.c.reg_read(UC_ARM_REG_R0)
 def invoke(self,entry,value,flags,sp_mod,original=False):
  c=self.c;self.phase='original' if original else 'wrapper';self.stack=0x203000+sp_mod;self.low_sp=self.stack;self.events=[];self.begin_handle=None;self.native_writes=0;self.critical=False
  if original:
   count=8 if entry==0x83ae10 else 6;c.mem_write(entry,self.raw[entry-BIAS:entry-BIAS+count]);md=Cs(CS_ARCH_ARM,CS_MODE_THUMB|CS_MODE_MCLASS);md.detail=True
   for i in md.disasm(self.raw[entry-BIAS:entry-BIAS+count],entry):self.ins[i.address]=i
  for k,r in enumerate(REGS):c.reg_write(r,0xa5000000+k)
  c.reg_write(UC_ARM_REG_R0,value);c.reg_write(UC_ARM_REG_SP,self.stack);c.reg_write(UC_ARM_REG_LR,STOP|1);c.reg_write(UC_ARM_REG_APSR,flags);c.reg_write(UC_ARM_REG_PRIMASK,self.prior)
  c.mem_write(self.stack-192,b'\x7c'*32);c.mem_write(self.stack,b'\xa6'*32);c.mem_write(0x20dbb8,b'\x35'*32)
  c.emu_start(entry|1,STOP,count=1500)
  assert c.reg_read(UC_ARM_REG_PC)==STOP and c.reg_read(UC_ARM_REG_SP)==self.stack and c.reg_read(UC_ARM_REG_PRIMASK)==self.prior and self.native_writes==1 and not self.critical
  assert bytes(c.mem_read(self.stack-192,32))==b'\x7c'*32 and bytes(c.mem_read(self.stack,32))==b'\xa6'*32
  assert bytes(c.mem_read(STATE-4,4))==b'\x5a'*4 and bytes(c.mem_read(STATE+8,4))==b'\x5a'*4
  assert bytes(c.mem_read(OUTER-4,4))==b'\x6b'*4 and bytes(c.mem_read(OUTER+8,4))==b'\x6b'*4
  return ([c.reg_read(r) for r in REGS],c.reg_read(UC_ARM_REG_APSR)&0xf0000000,bytes(c.mem_read(0x20dbb8,32)).hex())

def main():
 raw=(ROOT/'firmware/original/R11C_1304/RT11C_1.00.17_251215.bin').read_bytes();assert sha(raw)==PIN
 core_manifest=json.loads((CORE/'checkpoint.json').read_text())
 core_mismatches={n:dict(expected=pin,actual=sha((CORE/n).read_bytes())) for n,pin in core_manifest['files'].items() if sha((CORE/n).read_bytes())!=pin}
 # The historical command log may change on rerun; source/checks/object pins may not.
 assert set(core_mismatches)<= {'commands.json'},core_mismatches
 veneer_manifest=json.loads((VENEER/'source-checkpoint.json').read_text());assert all(sha((VENEER/n).read_bytes())==pin for n,pin in veneer_manifest['files'].items())
 build=HERE/'build';build.mkdir(exist_ok=True);obj=build/'scalar-wrappers.o';combined=build/'wrappers-and-core.o';lld=ROOT/'analysis/hid-project/tools/lld/usr/lib/llvm-21/bin/ld.lld'
 common=['clang','--target=arm-none-eabi','-mcpu=cortex-m0plus','-mthumb','-c']
 run(common+['-DPWNRING_SELECT_STOCK17_SCALAR_CONFIG_ABI=1',HERE/'scalar_wrappers.S','-o',obj])
 run([lld,'-r',obj,CORE/'build/config-revision-m0.o','-o',combined])
 audit_path=BASE/'runtime-port/notify-binding/check_notify_binding.py';spec=importlib.util.spec_from_file_location('existing_m0_audit',audit_path);audit=importlib.util.module_from_spec(spec);spec.loader.exec_module(audit)
 audit_wrapper=audit.audit(obj);audit_combined=audit.audit(combined);assert audit_combined['undefined']==[STATE_SYMBOL]
 objelf=ELFFile(io.BytesIO(obj.read_bytes()));exports=[s.name for s in objelf.get_section_by_name('.symtab').iter_symbols() if s['st_info']['bind']=='STB_GLOBAL' and s['st_shndx']!='SHN_UNDEF'];assert set(exports)=={'pwn_cfg_scalar0_write','pwn_cfg_scalar12_write'}
 objsym=objelf.get_section_by_name('.symtab');relocations=[]
 for section in objelf.iter_sections():
  if isinstance(section,RelocationSection):
   for r in section.iter_relocations():relocations.append(dict(offset=r['r_offset'],type=r['r_info_type'],symbol=objsym.get_symbol(r['r_info_sym']).name))
 assert {(r['symbol'],r['type']) for r in relocations}=={('pwn_cfg_write_begin',10),('pwn_cfg_write_commit',10),(STATE_SYMBOL,2)} and len(relocations)==3
 assert all(not(int(s['sh_flags'])&3==3) for s in ELFFile(io.BytesIO(combined.read_bytes())).iter_sections())
 with tempfile.TemporaryDirectory(prefix='r11c-real-scalars-',dir='/tmp') as tmp:
  t=Path(tmp);vobj=t/'veneer.o';run(common+[VENEER/'redirect.S','-o',vobj]);target=t/'fixture.elf';script=t/'fixture.ld'
  negative=subprocess.run([*common,str(HERE/'scalar_wrappers.S'),'-o',str(t/'unselected.o')],capture_output=True,text=True)
  assert negative.returncode and 'Select only with exact stock17' in negative.stderr
  script.write_text('ENTRY(pwn_cfg_scalar0_write)\nUNBOUND_pwn_cfg_revision_state = 0x201000;\nUNBOUND_scalar0_mutation = pwn_cfg_scalar0_write;\nUNBOUND_scalar12_mutation = pwn_cfg_scalar12_write;\nSECTIONS { .redirect0 0x83ae10 : { *(.redirect0) } .redirect12 0x83ae1e : { *(.redirect12) } .trampoline0 0x83a844 : { *(.trampoline0) } .trampoline12 0x83a84c : { *(.trampoline12) } .wrappers 0x880000 : { *(.text.pwn_cfg_scalar_wrappers) } .core : { *(.text*) *(.rodata*) } /DISCARD/ : { *(.ARM.exidx*) *(.ARM.extab*) } }\n')
  run([lld,'-T',script,combined,vobj,'-o',target]);elf=ELFFile(io.BytesIO(target.read_bytes()));probe=Machine(raw,elf,0)
  frames={n:core_stack(elf,probe.ins,n) for n in ('pwn_cfg_write_begin','pwn_cfg_write_commit')};bound=48+max(frames.values());cases=[];max_stack=0;handles=set()
  for entry in (0x83ae10,0x83ae1e):
   for k,value in enumerate((0,0x100,0x80000000,0xffffffff)):
    for prior in (0,1):
     for j,scenario in enumerate(('ready','outer','uninitialized','sticky')):
      m=Machine(raw,elf,prior);baseline=Machine(raw,elf,prior);outer=None
      if scenario in ('ready','outer'):assert m.core('pwn_cfg_boot_init',STATE)==1
      if scenario=='outer':assert m.core('pwn_cfg_write_begin',STATE,OUTER)==1;outer=m.writer(OUTER)
      if scenario=='sticky':
       m.c.mem_write(STATE,struct.pack('<IHH',0xfffffffe,0,0));assert m.core('pwn_cfg_write_begin',STATE,OUTER)==0 and m.state()[0]==0xffffffff
      flags=(0,0x60000000,0x90000000,0xf0000000)[(k+j+prior)%4];sp_mod=4*((k+j)%2)
      expected=baseline.invoke(entry,value,flags,sp_mod,True);actual=m.invoke(entry,value,flags,sp_mod)
      assert actual==expected and actual[0][1]==0x20dbc0
      names=[x[0] for x in m.events];tracked=scenario in ('ready','outer');assert names==(['begin','native_write','commit'] if tracked else ['begin','native_write'])
      state=m.state();assert state==({'ready':(2,0,1),'outer':(2,1,3),'uninitialized':(0,0,0),'sticky':(0xffffffff,0,0)}[scenario])
      handle=m.begin_handle;assert handle and handle%8==0;handles.add(handle);depth=m.stack-m.low_sp;assert depth<=bound;max_stack=max(max_stack,depth)
      assert m.events[1][2:4]==([2,2] if scenario=='outer' else [2,1] if scenario=='ready' else [0,0])
      if outer:
       assert m.core('pwn_cfg_read_begin',STATE)==0
       assert m.core('pwn_cfg_write_commit',STATE,*outer)==1 and m.core('pwn_cfg_read_begin',STATE)==2
      elif tracked:assert m.core('pwn_cfg_read_begin',STATE)==2
      else:assert m.core('pwn_cfg_read_begin',STATE)==0
      cases.append(dict(entry=hex(entry),r0=hex(value),flags=hex(flags),primask=prior,incoming_sp_mod8=sp_mod,scenario=scenario,events=names,state_after_wrapper=list(state),writer_address=hex(handle),stack_depth=depth,native_return_observables_equal=True,original_store_performed=True))
  assert len(cases)==64
  linked={s.name:int(s['sh_size']) for s in elf.iter_sections() if int(s['sh_flags'])&2 and int(s['sh_size'])}
  report=dict(checker_sha256=sha(Path(__file__).read_bytes()),wrapper_source_sha256=sha((HERE/'scalar_wrappers.S').read_bytes()),frozen_core_checkpoint_sha256=sha((CORE/'checkpoint.json').read_bytes()),historical_core_log_mismatch=core_mismatches,reused_veneer_checkpoint_sha256=sha((VENEER/'source-checkpoint.json').read_bytes()),object_audit=audit_wrapper,combined_audit=audit_combined,exports=exports,wrapper_relocations=relocations,unselected_build_rejected=True,wrapper_object_sha256=sha(obj.read_bytes()),combined_object_sha256=sha(combined.read_bytes()),linked_sections=linked,core_stack_frames=frames,static_max_stack_bound=bound,observed_max_stack=max_stack,private_writer_bytes=8,wrapper_owned_frame_max=48,fixture_only_state_address=hex(STATE),production_state_unbound=True,state_allocation_performed=False,genuine_boot_order_proved=False,synthetic_boot_calls_explicit=True,actual_compiled_m0_cases=64,native_original_comparison_executions=128,cases=cases,known_own_writer_addresses=[hex(a) for a in sorted(handles)],tracking_failure_never_suppresses_store=True,primask_preserved=True,no_opaque_work_under_owned_mask=True,all_return_registers_including_r12_lr_sp_and_nzcv_preserved=True,firmware_or_packing_changed=False,canonical_changes=False,device_calls=0,flash_ready=False)
  (HERE/'checks.json').write_text(json.dumps(report,indent=2)+'\n');(HERE/'commands.json').write_text(json.dumps(commands,indent=2)+'\n')
 print('PASS:64 real wrapper cases/128 native comparisons;state UNBOUND;wrapper',linked['.wrappers'],'B;core',linked['.core'],'B;maxstack',max_stack,'/',bound)
if __name__=='__main__':main()
