#!/usr/bin/env python3
"""Scalar12-only variant; reuse the frozen machine/stack audit, no old edits."""
from pathlib import Path
import hashlib,importlib.util,io,json,struct,subprocess,sys,tempfile
sys.dont_write_bytecode=True
from elftools.elf.elffile import ELFFile
from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB,CS_MODE_MCLASS
from capstone.arm import ARM_REG_R6
from unicorn.arm_const import UC_ARM_REG_R6
HERE=Path(__file__).resolve().parent;ROOT=HERE.parents[3];OLD=HERE.parent/'wrappers'
spec=importlib.util.spec_from_file_location('frozen_scalar_machine',OLD/'check_wrappers.py');old=importlib.util.module_from_spec(spec);spec.loader.exec_module(old)
CORE=old.CORE;STATE=old.STATE;OUTER=old.OUTER;PIN=old.PIN
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
class VariedR6(old.Machine):
 def __init__(self,raw,elf,prior,r6):
  self.incoming_r6=r6;self.r6_seeded=False;super().__init__(raw,elf,prior)
 def code(self,c,a,n,u):
  if self.phase in ('wrapper','original') and a==0x83ae1e and not self.r6_seeded:
   c.reg_write(UC_ARM_REG_R6,self.incoming_r6);self.r6_seeded=True
  super().code(c,a,n,u)
def main():
 frozen=json.loads((OLD/'source-checkpoint.json').read_text());assert all(sha(OLD/n)==pin for n,pin in frozen['files'].items())
 core=json.loads((CORE/'checkpoint.json').read_text());core_mismatches={n:dict(expected=pin,actual=sha(CORE/n)) for n,pin in core['files'].items() if sha(CORE/n)!=pin};assert set(core_mismatches)<={'commands.json'}
 raw=(ROOT/'firmware/original/R11C_1304/RT11C_1.00.17_251215.bin').read_bytes();assert hashlib.sha256(raw).hexdigest()==PIN
 build=HERE/'build';build.mkdir(exist_ok=True);obj=build/'scalar12.o';partial=build/'scalar12-and-core.o';lld=ROOT/'analysis/hid-project/tools/lld/usr/lib/llvm-21/bin/ld.lld'
 common=['clang','--target=arm-none-eabi','-mcpu=cortex-m0plus','-mthumb','-c'];old.run(common+['-DPWNRING_SELECT_STOCK17_SCALAR_CONFIG_ABI=1',HERE/'scalar12.S','-o',obj]);old.run([lld,'-r',obj,CORE/'build/config-revision-m0.o','-o',partial])
 audit_path=old.BASE/'runtime-port/notify-binding/check_notify_binding.py';s=importlib.util.spec_from_file_location('existing_scalar_audit',audit_path);audit=importlib.util.module_from_spec(s);s.loader.exec_module(audit)
 obj_audit=audit.audit(obj);partial_audit=audit.audit(partial);assert partial_audit['undefined']==[old.STATE_SYMBOL]
 e=ELFFile(io.BytesIO(obj.read_bytes()));symbols=list(e.get_section_by_name('.symtab').iter_symbols());exports=[x.name for x in symbols if x['st_info']['bind']=='STB_GLOBAL' and x['st_shndx']!='SHN_UNDEF'];assert exports==['pwn_cfg_scalar12_write']
 assert all(not(int(x['sh_flags'])&3==3) for x in ELFFile(io.BytesIO(partial.read_bytes())).iter_sections())
 md=Cs(CS_ARCH_ARM,CS_MODE_THUMB|CS_MODE_MCLASS);md.detail=True
 f=next(x for x in symbols if x.name=='pwn_cfg_scalar12_write');sec=e.get_section(f['st_shndx']);start=int(f['st_value'])&~1
 own=list(md.disasm(sec.data()[start:start+int(f['st_size'])],start));assert sum(i.size for i in own)==int(f['st_size'])
 assert all(ARM_REG_R6 not in set(i.regs_access()[0])|set(i.regs_access()[1]) for i in own)
 with tempfile.TemporaryDirectory(prefix='r11c-scalar12-only-',dir='/tmp') as tmp:
  t=Path(tmp);vobj=t/'veneer.o';old.run(common+[old.VENEER/'redirect.S','-o',vobj]);target=t/'fixture.elf';script=t/'fixture.ld'
  unselected=subprocess.run([*common,str(HERE/'scalar12.S'),'-o',str(t/'unselected.o')],capture_output=True,text=True)
  assert unselected.returncode and 'Select only with exact stock17' in unselected.stderr
  script.write_text('ENTRY(redirect12)\nUNBOUND_pwn_cfg_revision_state = 0x201000;\nUNBOUND_scalar12_mutation = pwn_cfg_scalar12_write;\nSECTIONS { .redirect12 0x83ae1e : { *(.redirect12) } .trampoline12 0x83a84c : { *(.trampoline12) } .wrapper 0x880000 : { *(.text.pwn_cfg_scalar12_write) } .core : { *(.text*) *(.rodata*) } /DISCARD/ : { *(.ARM.exidx*) *(.ARM.extab*) } }\n')
  old.run([lld,'--gc-sections',*[f'--undefined={n}' for n in old.APIS],'-T',script,partial,vobj,'-o',target]);elf=ELFFile(io.BytesIO(target.read_bytes()))
  allocated={x.name:int(x['sh_size']) for x in elf.iter_sections() if int(x['sh_flags'])&2 and int(x['sh_size'])};assert set(allocated)=={'.redirect12','.trampoline12','.wrapper','.core'} and allocated['.redirect12']==2 and allocated['.trampoline12']==8
  assert elf.get_section_by_name('.redirect12').data().hex()=='15e5' and elf.get_section_by_name('.trampoline12').data()[:4].hex()=='00490847'
  probe=VariedR6(raw,elf,0,0);frames={n:old.core_stack(elf,probe.ins,n) for n in ('pwn_cfg_write_begin','pwn_cfg_write_commit')}
  r6_saved={}
  for name in frames:
   symbol=next(x for x in elf.get_section_by_name('.symtab').iter_symbols() if x.name==name);a=int(symbol['st_value'])&~1;z=a+int(symbol['st_size']);instructions=[i for pc,i in probe.ins.items() if a<=pc<z]
   assert probe.ins[a].mnemonic=='push' and 'r6' in probe.ins[a].op_str and any(i.mnemonic=='pop' and 'r6' in i.op_str for i in instructions)
   r6_saved[name]=True
  bound=44+max(frames.values());maximum=0;cases=[]
  for k,value in enumerate((0,0x100,0x80000000,0xffffffff)):
   for prior in (0,1):
    for j,scenario in enumerate(('ready','outer','uninitialized','sticky')):
     poison=(0,0x12345678,0x80000000,0xffffffff)[(k+j)%4];m=VariedR6(raw,elf,prior,poison);baseline=VariedR6(raw,elf,prior,poison);outer=None
     if scenario in ('ready','outer'):assert m.core('pwn_cfg_boot_init',STATE)==1
     if scenario=='outer':assert m.core('pwn_cfg_write_begin',STATE,OUTER)==1;outer=m.writer(OUTER)
     if scenario=='sticky':m.c.mem_write(STATE,struct.pack('<IHH',0xfffffffe,0,0));assert m.core('pwn_cfg_write_begin',STATE,OUTER)==0
     flags=(0,0x60000000,0x90000000,0xf0000000)[(k+j+prior)%4];sp_mod=4*((k+j)%2)
     expected=baseline.invoke(0x83ae1e,value,flags,sp_mod,True);actual=m.invoke(0x83ae1e,value,flags,sp_mod)
     assert actual==expected and actual[0][1]==0x20dbc0 and actual[0][6]==poison
     tracked=scenario in ('ready','outer');events=[x[0] for x in m.events];assert events==(['begin','native_write','commit'] if tracked else ['begin','native_write'])
     state=m.state();assert state=={'ready':(2,0,1),'outer':(2,1,3),'uninitialized':(0,0,0),'sticky':(0xffffffff,0,0)}[scenario]
     assert m.events[1][2:4]==([2,2] if scenario=='outer' else [2,1] if scenario=='ready' else [0,0])
     depth=m.stack-m.low_sp;assert depth<=bound;maximum=max(maximum,depth)
     if outer:assert m.core('pwn_cfg_read_begin',STATE)==0 and m.core('pwn_cfg_write_commit',STATE,*outer)==1 and m.core('pwn_cfg_read_begin',STATE)==2
     elif tracked:assert m.core('pwn_cfg_read_begin',STATE)==2
     else:assert m.core('pwn_cfg_read_begin',STATE)==0
     cases.append(dict(r0=hex(value),primask=prior,incoming_flags=hex(flags),incoming_sp_mod8=sp_mod,incoming_r6=hex(poison),scenario=scenario,events=events,state_after=list(state),native_return_registers_flags_and_store_equal=True,stack_depth=depth))
  assert len(cases)==32 and all(sha(OLD/n)==pin for n,pin in frozen['files'].items())
  result=dict(checker_sha256=sha(Path(__file__)),wrapper_source_sha256=sha(HERE/'scalar12.S'),frozen_two_scalar_checkpoint_sha256=sha(OLD/'source-checkpoint.json'),reused_machine_checker_sha256=sha(OLD/'check_wrappers.py'),historical_files_unchanged=True,core_checkpoint_sha256=sha(CORE/'checkpoint.json'),historical_core_log_mismatch=core_mismatches,object_audit=obj_audit,combined_audit=partial_audit,exports=exports,unselected_build_rejected=True,wrapper_object_sha256=sha(obj),combined_object_sha256=sha(partial),linked_sections=allocated,wrapper_no_r6_read_or_write=True,core_r6_save_restore_reused=r6_saved,core_stack_frames=frames,wrapper_owned_frame_max=44,max_stack_bound=bound,observed_max_stack=maximum,private_writer_bytes=8,veneer_bytes=8,entry_bytes=2,cases=cases,actual_m0_cases=32,native_original_comparison_executions=64,production_state_unbound=True,state_allocation_performed=False,synthetic_ram_and_boot_explicit=True,genuine_native_boot_or_hooks_proved=False,packing_or_production_changed=False,device_calls=0,flash_ready=False)
  (HERE/'checks.json').write_text(json.dumps(result,indent=2)+'\n');(HERE/'commands.json').write_text(json.dumps(old.commands,indent=2)+'\n')
 print('PASS:32 scalar12 cases/64 native comparisons;wrapper',allocated['.wrapper'],'B;single veneer8B;maxstack',maximum,'/',bound,';state UNBOUND;104B history unchanged')
if __name__=='__main__':main()
