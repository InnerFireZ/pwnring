#!/usr/bin/env python3
"""One ordinary bulk body; emulator-only B16/PUSH resume, no revision wrapper."""
from pathlib import Path
import hashlib,importlib.util,json,struct
from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB,CS_MODE_MCLASS,CS_GRP_JUMP,CS_GRP_CALL
from capstone.arm import ARM_OP_IMM,ARM_OP_REG,ARM_OP_MEM,ARM_REG_SP,ARM_REG_PC
from unicorn import UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE
from unicorn.arm_const import *
HERE=Path(__file__).resolve().parent;BIAS=0x825fb0;ENTRY=0x83ae8e;END=0x83aeda;F=0x83a844;PROXY=F+8
s=importlib.util.spec_from_file_location('resume_fixture',HERE.parents[1]/'check_native_transport.py');f=importlib.util.module_from_spec(s);s.loader.exec_module(f)
def sha(b):return hashlib.sha256(b).hexdigest()
def b16(site,target):
 offset=target-site-4
 assert not offset&1 and -2048<=offset<=2046
 return struct.pack('<H',0xe000|((offset>>1)&0x7ff))
def main():
 raw=f.ORIGINAL.read_bytes();assert sha(raw)==f.PIN;read=lambda a,n:raw[a-BIAS:a-BIAS+n]
 assert read(ENTRY,2)==bytes.fromhex('10b5') and read(END-2,2)==bytes.fromhex('10bd')
 md=Cs(CS_ARCH_ARM,CS_MODE_THUMB|CS_MODE_MCLASS);md.detail=True;body=list(md.disasm(read(ENTRY,END-ENTRY),ENTRY));assert sum(i.size for i in body)==END-ENTRY
 stack_uses=[hex(i.address) for i in body if any((o.type==ARM_OP_REG and o.reg==ARM_REG_SP)or(o.type==ARM_OP_MEM and o.mem.base==ARM_REG_SP)for o in i.operands)]
 assert stack_uses==[] # PUSH/POP have implicit SP; no original argument/local SP loads.
 literals=[]
 for i in body:
  for o in i.operands:
   if o.type==ARM_OP_MEM and o.mem.base==ARM_REG_PC:
    a=((i.address+4)&~3)+o.mem.disp;literals.append(dict(instruction=hex(i.address),literal=hex(a),value=hex(struct.unpack('<I',read(a,4))[0])))
 assert literals==[dict(instruction='0x83aebc',literal='0x83b1dc',value='0x20dbc0')]
 references=[];words=[]
 for off in range(len(raw)-3):
  a=BIAS+off;v=struct.unpack_from('<I',raw,off)[0]
  if ENTRY<=(v&~1)<END:words.append(dict(address=hex(a),value=hex(v)))
  if off<0x450 or off&1:continue
  i=next(md.disasm(raw[off:off+4],a),None)
  if i and(i.group(CS_GRP_JUMP)or i.group(CS_GRP_CALL))and i.operands and i.operands[0].type==ARM_OP_IMM:
   target=i.operands[0].imm&0xffffffff
   if ENTRY<=target<END:references.append(dict(source=hex(a),mnemonic=i.mnemonic,target=hex(target),external=not ENTRY<=a<END))
 external=[x for x in references if x['external']];assert external==[dict(source='0x82acac',mnemonic='bl',target='0x83ae8e',external=True)] and not words
 ram,boot,_=f.stock.initialize(raw)
 def execute(record,flags,prior,variant):
  c=f.stock.setup(raw,ram,boot);guard=f.seed(c);sp=0x202fc0 if variant=='callable_proxy' else 0x203000;stop=0x1010 if variant=='callable_proxy' else 0x1000
  c.mem_write(0x202e00,b'\x5a'*0x240);c.mem_write(0x202000,record);c.mem_write(0x20dbc0,b'\x6c'*24)
  if variant=='redirect':c.mem_write(ENTRY,b16(ENTRY,F));c.mem_write(F,read(ENTRY,2)+b16(F+2,ENTRY+2))
  elif variant=='callable_proxy':c.mem_write(PROXY,read(ENTRY,2)+b16(PROXY+2,ENTRY+2))
  calls=[];writes=[];caller_reads=[];timeline=[];visits=[]
  def code(cpu,a,size,user):
   if a==stop:timeline.append(['return',hex(a)]);cpu.emu_stop();return
   if a in (F,F+2,PROXY,PROXY+2):visits.append(hex(a))
   if a in (0x83ae10,0x83ae2a,0x83adf8):calls.append([hex(a)]+[cpu.reg_read(r)for r in f.REGS])
   if a==0x82c7c2:
    calls.append([hex(a)]+[cpu.reg_read(r)for r in f.REGS]);timeline.append(['notification',cpu.reg_read(UC_ARM_REG_R0)])
    for r,v in zip(f.REGS,[0xc0ffee11,0xbada0001,0xbada0002,0xbada0003]):cpu.reg_write(r,v)
    cpu.reg_write(UC_ARM_REG_APSR,0xa0000000);f.returned(cpu);return
   assert a not in (0x83af72,0x83b3f6,0x83b39c,0x83b32a)
   if a<0x40000:raise AssertionError('Unexpected external helper '+hex(a))
  def store(cpu,access,a,size,value,user):
   if 0x20dbc0<=a<0x20dbd8:
    row=[hex(cpu.reg_read(UC_ARM_REG_PC)),hex(a),size,value];writes.append(row);timeline.append(['store',*row])
  def caller_read(cpu,access,a,size,value,user):caller_reads.append([hex(a),size])
  c.hook_add(UC_HOOK_CODE,code);c.hook_add(UC_HOOK_MEM_WRITE,store);c.hook_add(UC_HOOK_MEM_READ,caller_read,begin=sp,end=sp+63)
  for r,v in zip(f.REGS,[0x202000,0x11111111,0x22222222,0x33333333]):c.reg_write(r,v)
  c.reg_write(UC_ARM_REG_SP,sp);c.reg_write(UC_ARM_REG_LR,stop|1);c.reg_write(UC_ARM_REG_APSR,flags);c.reg_write(UC_ARM_REG_PRIMASK,prior)
  c.emu_start((PROXY if variant=='callable_proxy' else ENTRY)|1,0,count=2000)
  assert c.reg_read(UC_ARM_REG_PC)==stop and c.reg_read(UC_ARM_REG_SP)==sp and c.reg_read(UC_ARM_REG_PRIMASK)==prior
  assert [c.reg_read(r)for r in f.CALLEE]==[0x12340000+i for i in range(8)]
  assert bytes(c.mem_read(0x202d00,32))==guard and not caller_reads and bytes(c.mem_read(0x202000,16))==record
  assert timeline[-2][0]=='store' and timeline[-2][1]=='0x83aed6' and timeline[-1][0]=='return'
  assert next(i for i,x in enumerate(timeline)if x[0]=='notification')<len(timeline)-2
  snapshot=dict(config=bytes(c.mem_read(0x20dbc0,24)).hex(),calls=calls,writes=writes,registers=[c.reg_read(r)for r in f.REGS],nzcv=hex(c.reg_read(UC_ARM_REG_APSR)&0xf0000000),primask=prior)
  return dict(variant=variant,sp=hex(sp),return_pc=hex(stop),visits=visits,timeline=timeline,snapshot=snapshot,caller_stack_argument_reads=caller_reads,passed=True)
 cases=[]
 for values in [(1,1,2,1,8,30,20,45),(2,2,0,0,0,0,23,59),(0,0,255,2,22,0,1,0),(1,1,5,1,0,0,0,0)]:
  record=bytearray(16)
  for off,v in zip((2,3,4,6,7,8,9,10),values):record[off]=v
  for flags,prior in [(0x90000000,0),(0x60000000,1)]:
   runs=[execute(bytes(record),flags,prior,v)for v in ('original','redirect','callable_proxy')]
   assert runs[0]['snapshot']==runs[1]['snapshot']==runs[2]['snapshot']
   cases.append(dict(record=record.hex(),entry_nzcv=hex(flags),entry_primask=prior,runs=runs,passed=True))
 assert sha(f.ORIGINAL.read_bytes())==f.PIN
 inputs=[Path(__file__),HERE.parents[1]/'check_native_transport.py',HERE.parent/'alias-closure/chunk3-checks.json']
 r=dict(stock_sha256=f.PIN,bulk_range=dict(start=hex(ENTRY),end_exclusive=hex(END),sha256=sha(read(ENTRY,END-ENTRY))),original_prologue=read(ENTRY,2).hex(),original_epilogue=read(END-2,2).hex(),references=references,fixed_pointer_words=words,pc_relative_literals=literals,explicit_sp_operands=stack_uses,
  callback_f_range=['0x83a844','0x83a8ac'],entry_b16_to_f=b16(ENTRY,F).hex(),fixture_proxy_at_f=(read(ENTRY,2)+b16(F+2,ENTRY+2)).hex(),independently_callable_proxy=hex(PROXY),independent_proxy_bytes=(read(ENTRY,2)+b16(PROXY+2,ENTRY+2)).hex(),cases=cases,comparison_sets=len(cases),native_executions=len(cases)*3,
  future_wrapper_bound=False,substitutions=['82c7c2 notification records args and deliberately clobbers caller-saved registers/NZCV; no implementation followed','Entry/proxy bytes exist only in each isolated Unicorn instance; original file unchanged'],source_hashes={str(p):sha(p.read_bytes())for p in inputs},range_allocated=False,firmware_file_written=False,core_changed=False,device_calls=0,flash_ready=False)
 (HERE/'resume-checks.json').write_text(json.dumps(r,indent=2)+'\n');(HERE/'bulk-function.txt').write_text('\n'.join(f'{i.address:08x} {i.bytes.hex():8} {i.mnemonic:7} {i.op_str}'for i in body)+'\n')
 print('PASS8 triple comparisons/24 native executions: original,entryB16+PUSH-resume,callable lower-stack proxy;wrapper unbound.')
if __name__=='__main__':main()
