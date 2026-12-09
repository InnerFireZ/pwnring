#!/usr/bin/env python3
"""Original guard CFG, fixed candidate code/pool ingress and byte pins; no image."""
from pathlib import Path
import hashlib,json,struct,tempfile
from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
from capstone.arm import ARM_REG_R0,ARM_OP_IMM
import check_predicates as proof
HERE=Path(__file__).resolve().parent;ROOT=HERE.parents[3];BIAS=0x825fb0
def main():
 raw=(ROOT/'firmware/original/R11C_1304/RT11C_1.00.17_251215.bin').read_bytes();assert hashlib.sha256(raw).hexdigest()==proof.PIN
 md=Cs(CS_ARCH_ARM,CS_MODE_THUMB);md.detail=True
 def read(a,n):return raw[a-BIAS:a-BIAS+n]
 def returns(entry,end,start):
  ins={i.address:i for i in md.disasm(read(entry,end-entry),entry)};todo=[(start,None)];seen=set();outputs=set()
  while todo:
   pc,r0=todo.pop()
   if (pc,r0) in seen:continue
   seen.add((pc,r0));i=ins[pc]
   if i.mnemonic=='pop' and 'pc' in i.op_str:outputs.add(r0);continue
   if i.mnemonic=='bx' and i.op_str=='lr':outputs.add(r0);continue
   if i.mnemonic=='bl':todo.append((pc+i.size,None));continue
   if i.mnemonic.startswith('b') and i.mnemonic not in ('bics','bkpt'):
    assert i.operands[0].type==ARM_OP_IMM
    todo.append((i.operands[0].imm,r0))
    if i.mnemonic!='b':todo.append((pc+i.size,r0))
    continue
   _,writes=i.regs_access()
   if ARM_REG_R0 in writes:
    r0=i.operands[1].imm if i.mnemonic in ('movs','mov') and i.operands[0].reg==ARM_REG_R0 and i.operands[1].type==ARM_OP_IMM else None
   todo.append((pc+i.size,r0))
  return sorted(outputs,key=lambda x:-1 if x is None else x),len(seen)
 for a,h in {0x83f246:'3721',0x83f24a:'0901',0x83f24e:'8e42',0x83f250:'02da',0x83f258:'052c',0x83f25a:'03da',0x83f11c:'052f',0x83f11e:'01da'}.items():assert read(a,2).hex()==h
 cfg=[]
 for args,expected in [((0x83f240,0x83f3c2,0x83f264),[1]),((0x83f240,0x83f3c2,0x83f25c),[0]),((0x83f240,0x83f3c2,0x83f252),[0]),((0x83f0e8,0x83f226,0x83f124),[1]),((0x83f0e8,0x83f226,0x83f120),[0])]:
  values,n=returns(*args);assert values==expected,(args,values)
  cfg.append(dict(start=hex(args[2]),possible_normal_returns=values,abstract_instruction_states=n))
 with tempfile.TemporaryDirectory(prefix='r11c-calc-closure-',dir='/tmp') as tmp:replacements,obj_hash=proof.assemble(Path(tmp))
 functions=[(0x83f0e8,0x83f240),(0x83f240,0x83f3d0)]
 ranges=[(a+len(replacements[a]),z) for a,z in functions]
 assert ranges==[(0x83f118,0x83f240),(0x83f254,0x83f3d0)]
 branches=[];words=[];adrs=[];loads=[]
 def inside(a):return any(x<=a<z for x,z in functions)
 for off in range(len(raw)):
  a=BIAS+off
  if off+4<=len(raw):
   w=struct.unpack_from('<I',raw,off)[0]
   if inside(w&~1):words.append([hex(a),hex(w)])
  if off<0x450 or a&1 or off+2>len(raw):continue
  h=struct.unpack_from('<H',raw,off)[0];i=next(md.disasm(raw[off:off+4],a),None)
  if h&0xf800==0xa000:
   t=((a+4)&~3)+4*(h&255)
   if inside(t):adrs.append([a,t])
  if h&0xf800==0x4800:
   t=((a+4)&~3)+4*(h&255)
   if inside(t):loads.append([a,t])
  if i and i.mnemonic.startswith('b') and i.mnemonic not in ('bx','blx','bkpt','bics') and i.op_str.startswith('#'):
   t=int(i.op_str[1:],16)
   if inside(t):branches.append([a,i.mnemonic,t])
 # These two halfwords decode as BLE only when data is treated as code.
 # Each is the low half of a complete pinned RAM literal following a return.
 literal_false_matches=[]
 for pool,consumer in ((0x83f000,0x83efe2),(0x83f020,0x83f00c)):
  assert read(pool,4)==struct.pack('<I',0x20dd74)
  h=struct.unpack('<H',read(consumer,2))[0]
  assert h&0xf800==0x4800 and ((consumer+4)&~3)+4*(h&255)==pool
  literal_false_matches.append(dict(address=hex(pool),bytes=read(pool,4).hex(),literal_consumer=hex(consumer)))
 external=[x for x in branches if not inside(x[0]) and x[0] not in (0x83f000,0x83f020)]
 assert external==[[0x83f734,'bl',0x83f240],[0x83f7a4,'bl',0x83f0e8]],external
 assert not words and all(inside(a) for a,_ in adrs) and all(inside(a) for a,_ in loads)
 # Smoothing prefix keeps the existing native divider BL at its exact address;
 # only its workspace literal moves within the preserved48-byte prefix.
 assert replacements[0x83f0e8][:2]==read(0x83f0e8,2)
 assert replacements[0x83f0e8][4:30]==read(0x83f0ec,26)
 assert replacements[0x83f0e8][44:48]==struct.pack('<I',0x20dbe8)
 result=dict(stock_sha256=proof.PIN,checker_sha256=proof.sha(Path(__file__)),predicate_source_sha256=proof.sha(HERE/'predicates.S'),guard_cfg_checks=cfg,external_entries=[[hex(a),m,hex(t)] for a,m,t in external],literal_false_matches=literal_false_matches,address_words=words,adr_references=[[hex(a),hex(t)] for a,t in adrs],pool_consumers=[[hex(a),hex(t)] for a,t in loads],replacements=[dict(address=hex(a),expected=read(a,len(b)).hex(),replacement=b.hex(),bytes=len(b)) for a,b in sorted(replacements.items())],candidate_ranges=[dict(start=hex(a),end_exclusive=hex(z),bytes=z-a,sha256=hashlib.sha256(read(a,z-a)).hexdigest()) for a,z in ranges],potential_raw_bytes=sum(z-a for a,z in ranges),prefix_literal_preserved=True,retained_data_checks_in_this_script=False,data_proof_location='output-checks.json and predicate-checks.json with separately pinned arithmetic/initializer qualifications',qualified_for_packing=False,static_limit='Observed instruction/ADR/PC-load/full-byte-word references; arbitrary computed references not globally disproved',canonical_changes=False,flash_ready=False)
 (HERE/'closure-checks.json').write_text(json.dumps(result,indent=2)+'\n')
 print('PASS:5 normal-return CFG proofs,2 exact caller entries,pool ingress closure,676 potential bytes;data proof in separate receipts')
if __name__=='__main__':main()
