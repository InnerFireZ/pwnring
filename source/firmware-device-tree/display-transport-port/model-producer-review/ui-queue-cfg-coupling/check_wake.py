#!/usr/bin/env python3
"""Counterexamples only: no token-coupling implementation or replay provider."""
from pathlib import Path
import hashlib,importlib.util,io,json,struct,subprocess,tempfile
from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB,CS_MODE_MCLASS
from elftools.elf.elffile import ELFFile
from unicorn import UC_HOOK_CODE
from unicorn.arm_const import *
HERE=Path(__file__).resolve().parent;BASE=HERE.parents[2];ROOT=BASE.parents[1];BIAS=0x825fb0
CORE=HERE.parent/'config-revision-core';STATE=0x201000;HANDLE=0x201100;QUEUE=0x20d82e;SEM_SLOT=0x208a4c;SEM=0x202600
s=importlib.util.spec_from_file_location('ui_wake_fixture',HERE.parents[1]/'check_native_transport.py');f=importlib.util.module_from_spec(s);s.loader.exec_module(f)
LLD=ROOT/'analysis/hid-project/tools/lld/usr/lib/llvm-21/bin/ld.lld'
def sha(b):return hashlib.sha256(b).hexdigest()
class Witness:
 def __init__(self,raw,ram,boot,elf):
  self.c=f.stock.setup(raw,ram,boot);self.c.mem_map(0x880000,0x10000);self.symbols={s.name:int(s['st_value'])for s in elf.get_section_by_name('.symtab').iter_symbols()if s.name}
  for section in elf.iter_sections():
   if int(section['sh_flags'])&2 and section['sh_type']!='SHT_NOBITS'and int(section['sh_size']):self.c.mem_write(int(section['sh_addr']),section.data())
  self.c.mem_write(STATE,bytes(8));self.c.mem_write(QUEUE,bytes(12));self.c.mem_write(SEM_SLOT,struct.pack('<I',SEM));self.c.mem_write(0x208a08,b'\x03')
  self.credits=0;self.events=[];self.waiting=False;self.reason=None;self.defer_entry=False;self.skip_render=False;self.formats=[]
  self.c.hook_add(UC_HOOK_CODE,self.code)
 def code(self,c,a,n,u):
  if a==0x1000:c.emu_stop();return
  if a==0x13388:
   assert c.reg_read(UC_ARM_REG_R0)==SEM;self.credits+=1;self.events.append(['qc_sem_give',self.credits]);f.returned(c,1);return
  if a==0x13360:
   assert self.waiting and c.reg_read(UC_ARM_REG_R0)==SEM and c.reg_read(UC_ARM_REG_R1)==0xffffffff
   if not self.credits:self.events.append(['qc_wait_would_block',self.credits]);self.reason='would_block';c.emu_stop()
   else:self.credits-=1;self.events.append(['qc_take',self.credits]);f.returned(c,1)
   return
  if a==0x827302:
   assert self.waiting;self.reason='opaque_services_next';self.events.append(['stop_before_opaque_APP_services']);c.emu_stop();return
  if a==0x838a58 and self.defer_entry:self.events.append(['hypothetical_busy_entry_defer']);f.returned(c);return
  if a in (0x3f848,0x3f914):
   dest,arg=[c.reg_read(r)for r in f.REGS[:2]]
   if a==0x3f848:
    n=c.reg_read(UC_ARM_REG_R2);assert n in(6,12);c.mem_write(dest,bytes(c.mem_read(arg,n)));self.events.append(['modeled_copy',hex(dest),hex(arg),n])
   else:assert(dest,arg)==(QUEUE,12);c.mem_write(dest,bytes(arg));self.events.append(['modeled_clear_native_records'])
   f.returned(c);return
  if a==0x8387d8:
   args=[c.reg_read(r)for r in f.REGS[:2]];self.formats.append(args);self.events.append(['formatter_skipped_for_defer'if self.skip_render else'formatter_boundary',*args]);f.returned(c);return
  if 0x880000<=a<0x881000:return
  assert any(x<=a<z for x,z in [(0x838a58,0x838ac8),(0x838aca,0x838b24),(0x827128,0x827138),(0x8272f2,0x827304),(0x83e8fc,0x83e916)]),hex(a)
 def call(self,entry,*args):
  guard=f.seed(self.c);self.c.reg_write(UC_ARM_REG_SP,0x203000);self.c.reg_write(UC_ARM_REG_LR,0x1001);f.stock.call(self.c,entry,*args);f.preserved(self.c,guard);return self.c.reg_read(UC_ARM_REG_R0)
 def core(self,name,*args):return self.call(self.symbols[name],*args)
 def writer(self):return struct.unpack('<II',self.c.mem_read(HANDLE,8))
 def pending(self):return bytes(self.c.mem_read(QUEUE,12)).hex()
 def wait(self):
  context=self.c.context_save();self.waiting=True;self.reason=None;self.c.reg_write(UC_ARM_REG_R4,0x208a44);self.c.reg_write(UC_ARM_REG_R6,0)
  self.c.emu_start(0x8272f3,0,count=100);assert self.reason in('would_block','opaque_services_next');self.c.context_restore(context);self.waiting=False;return self.reason
def main():
 raw=f.ORIGINAL.read_bytes();assert sha(raw)==f.PIN;ram,boot,_=f.stock.initialize(raw);obj=CORE/'build/config-revision-m0.o';assert sha(obj.read_bytes())=='411e2576a319cfe58b6ab56101edefbc5bac0085dbaf4510efdff1aaf222c7b9'
 sdk=Path('/tmp/orbit-r11c-sdk-reference/vendor/realtek/BEE3_SDK_V1.4.1/sdk');sync=sdk/'inc/os/os_sync.h';mapping=sdk/'board/evb/ble_peripheral/gcc/build/app.map'
 assert '0xFFFFFFFF  Block infinitely until the semaphore taken.'in sync.read_text();assert '0x00013361                        os_sem_take = 0x13361'in mapping.read_text()and'0x00013389                        os_sem_give = 0x13389'in mapping.read_text()
 assert struct.unpack_from('<I',raw,0x827388-BIAS)[0]==0x208a44
 with tempfile.TemporaryDirectory(prefix='r11c-ui-wake-',dir='/tmp')as tmp:
  t=Path(tmp);ld=t/'core.ld';ld.write_text('ENTRY(pwn_cfg_boot_init)\nSECTIONS { .text 0x880000 : { *(.text*) *(.rodata*) } /DISCARD/ : { *(.ARM.exidx*) *(.ARM.extab*) } }\n');target=t/'core.elf';p=subprocess.run([str(LLD),'-T',str(ld),str(obj),'-o',str(target)],capture_output=True,text=True);assert not p.returncode,p.stderr;elf=ELFFile(io.BytesIO(target.read_bytes()))
  # Before-copy deferral breaks the native pending-implies-wake invariant.
  w=Witness(raw,ram,boot,elf);assert w.core('pwn_cfg_boot_init',STATE)and w.core('pwn_cfg_write_begin',STATE,HANDLE);intent=w.writer()[0];assert intent==2
  w.call(0x838aca,15,2,0);published=w.pending();assert w.credits==1 and w.wait()=='opaque_services_next'and not w.credits
  assert w.core('pwn_cfg_read_begin',STATE)==0;w.defer_entry=True;w.call(0x838a58);assert w.pending()==published and not w.credits
  gives=sum(e[0]=='qc_sem_give'for e in w.events);assert w.core('pwn_cfg_write_commit',STATE,*w.writer())and w.core('pwn_cfg_read_begin',STATE)==intent
  assert sum(e[0]=='qc_sem_give'for e in w.events)==gives and not w.credits
  w.call(0x838aca,15,5,0);assert w.pending()=='0f0005000000000000000000'and sum(e[0]=='qc_sem_give'for e in w.events)==gives
  assert w.wait()=='would_block';before_copy=dict(events=list(w.events),pending=w.pending(),intent=intent,credits=0,commit_did_not_wake=True,same_cause_did_not_wake=True,passed=True)
  # An explicit correct-task wake is a positive control, not an implementation.
  w.call(0x827128,0,0x3cb);assert w.wait()=='opaque_services_next';w.defer_entry=False;w.call(0x838a58)
  assert w.pending()==bytes(12).hex()and w.formats==[[5,0]];positive=dict(explicit_qc_wake_reaches_consumer_if_APP_services_return=True,formatter_args=w.formats,events=w.events[len(before_copy['events']):],passed=True)
  # After-copy deferral loses durable native payload when local stack expires.
  v=Witness(raw,ram,boot,elf);assert v.core('pwn_cfg_boot_init',STATE)and v.core('pwn_cfg_write_begin',STATE,HANDLE)
  v.call(0x838aca,15,2,0);assert v.wait()=='opaque_services_next';v.skip_render=True;v.call(0x838a58)
  assert v.pending()==bytes(12).hex()and v.formats==[[2,0]]
  assert v.core('pwn_cfg_write_commit',STATE,*v.writer());v.call(0x827128,0,0x3cb);assert v.wait()=='opaque_services_next';v.call(0x838a58);assert v.formats==[[2,0]]
  after_copy=dict(events=v.events,pending=v.pending(),record_only_in_expired_local_stack=True,explicit_wake_cannot_recover_cleared_record=True,passed=True)
  # An older intent cannot become current again merely by waiting or waking.
  z=Witness(raw,ram,boot,elf);assert z.core('pwn_cfg_boot_init',STATE)and z.core('pwn_cfg_write_begin',STATE,HANDLE);old_intent=z.writer()[0]
  z.call(0x838aca,15,2,0);assert z.wait()=='opaque_services_next';assert z.core('pwn_cfg_write_commit',STATE,*z.writer());old_read=z.core('pwn_cfg_read_begin',STATE);assert old_read==old_intent
  assert z.core('pwn_cfg_write_begin',STATE,HANDLE)and z.core('pwn_cfg_write_commit',STATE,*z.writer());current=z.core('pwn_cfg_read_begin',STATE);assert current==3 and not z.core('pwn_cfg_read_valid',STATE,old_read)
  z.defer_entry=True;z.call(0x838a58);assert z.pending()=='0f0002000000000000000000';assert z.wait()=='would_block'
  stale=dict(old_intent=old_intent,current=current,old_read_rejected=True,pending=z.pending(),events=z.events,waiting_for_old_equality_cannot_resolve=True,passed=True)
 md=Cs(CS_ARCH_ARM,CS_MODE_THUMB|CS_MODE_MCLASS);units=[];listing=[]
 for a,end,role in[(0x838aca,0x838b24,'publisher'),(0x838a58,0x838ac8,'consumer'),(0x827128,0x827138,'qc_app semaphore wake helper')]:
  b=raw[a-BIAS:end-BIAS];units.append(dict(start=hex(a),end_exclusive=hex(end),role=role,sha256=sha(b)))
  # The native consumer has a documented inline switch table.
  spans=[(a,0x838a90),(0x838a9a,end)]if a==0x838a58 else[(a,end)]
  for x,y in spans:listing.extend(f'{i.address:08x} {i.bytes.hex():8} {i.mnemonic:7} {i.op_str}'for i in md.disasm(raw[x-BIAS:y-BIAS],x))
 inputs=[Path(__file__),obj,sync,mapping,HERE.parents[1]/'caller-context-review/caller-checks.json',HERE.parent/'config-revision-core/config_revision.c',BASE/'runtime-port/APP-WAKE.md',BASE/'runtime-port/stock17_app_io.c']
 r=dict(stock_sha256=f.PIN,three_selected_native_units=units,before_copy_counterexample=before_copy,explicit_wake_positive_control=positive,after_copy_counterexample=after_copy,stale_counterexample=stale,source_hashes={str(p):sha(p.read_bytes())for p in inputs},ordinary_APP_route_reused=['8272f2..827302','827326 calls838a58'],opaque_components_not_entered=True,
  substitutions=['SDK os_sem_give/take modeled; native helper and wait-prefix instructions execute','Proposed busy/mismatch entry defer is a declared hypothetical hook decision, not implemented coupling','ROM copy/clear modeled as already qualified','Formatter boundary records args and returns; no frame/peripheral code','Remaining qc_app component services are not followed; positive service control invokes consumer explicitly'],
  truthful_automatic_replay_established=False,coupling_implemented=False,new_cfg_stamp_allocation=0,new_production_code_bytes=0,hooks_installed=False,core_modified=False,canonical_changes=False,device_calls=0,flash_ready=False)
 (HERE/'wake-checks.json').write_text(json.dumps(r,indent=2)+'\n');(HERE/'native-units.txt').write_text('\n'.join(listing)+'\n')
 print('PASS3 counterexamples +explicit qc_app wake control; stopped before coupling implementation.')
if __name__=='__main__':main()
