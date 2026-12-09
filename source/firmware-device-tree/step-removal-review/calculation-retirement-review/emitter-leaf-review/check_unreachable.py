#!/usr/bin/env python3
"""Observed-reference closure of exactly two original step leaves; no image."""
from pathlib import Path
import hashlib,json,struct
from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
HERE=Path(__file__).resolve().parent;ROOT=HERE.parents[4];BIAS=0x825fb0
STOCK='2d0f480efde36a17bdd1896020fff2a4f2b3105da72077b1d0b9664a29aaf1c2'
PRIOR='f4e3be9b1ac66cbdb0bdd2a1e597245cf6d17b50dda7325d7c97f1257ede5a3e'
SPANS=((0x83f068,0x83f0e0),(0x83f8e8,0x83f904))
def sha(data):return hashlib.sha256(data).hexdigest()
def inside(a,spans=SPANS):return any(x<=a<z for x,z in spans)
def main():
 raw=(ROOT/'firmware/original/R11C_1304/RT11C_1.00.17_251215.bin').read_bytes();assert sha(raw)==STOCK
 prior_path=HERE.parent/'reclaim-contract.json';assert sha(prior_path.read_bytes())==PRIOR
 prior=json.loads(prior_path.read_text());retired=[(int(x['start'],16),int(x['end_exclusive'],16)) for x in prior['potential_overwrite_ranges']]
 assert retired==[(0x83f118,0x83f240),(0x83f254,0x83f3d0)]
 # Build only an in-memory guard overlay; no firmware output or packing.
 effective=bytearray(raw)
 for p in prior['required_retained_prefixes']:
  a=int(p['address'],16);old=bytes.fromhex(p['expected']);new=bytes.fromhex(p['replacement'])
  assert raw[a-BIAS:a-BIAS+len(old)]==old and len(old)==len(new)==p['bytes']
  effective[a-BIAS:a-BIAS+len(new)]=new
 md=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
 refs={k:[] for k in ('words','branches','adr','literal_loads')};pool_uses={a:[] for a in (0x83f0e0,0x83f0e4,0x83f900)}
 for off in range(len(effective)):
  a=BIAS+off
  if off+4<=len(effective):
   w=struct.unpack_from('<I',effective,off)[0]
   if inside(w&~1):refs['words'].append([a,w])
  if off<0x450 or a&1 or off+4>len(effective):continue
  h=struct.unpack_from('<H',effective,off)[0]
  if h&0xf800 in (0xa000,0x4800):
   t=((a+4)&~3)+4*(h&255)
   if h&0xf800==0x4800 and t in pool_uses:pool_uses[t].append(a)
   if inside(t):refs['adr' if h&0xf800==0xa000 else 'literal_loads'].append([a,t])
  i=next(md.disasm(bytes(effective[off:off+4]),a),None)
  if i and i.mnemonic.startswith('b') and i.mnemonic not in ('bx','blx','bics','bkpt') and i.op_str.startswith('#'):
   t=int(i.op_str[1:],16)
   if inside(t):refs['branches'].append([a,i.mnemonic,t])
 assert not refs['words'] and not refs['adr']
 assert refs['literal_loads']==[[0x83f8e8,0x83f900]]
 assert pool_uses=={0x83f0e0:[0x83f06a,0x83f078,0x83f07c],0x83f0e4:[0x83f076],0x83f900:[0x83f8e8]}
 # The sole apparent external interior BLE is a complete RAM literal after
 # the emitter's POP-PC, not an unexplained executable ingress.
 assert raw[0x83f0de-BIAS:0x83f0e8-BIAS].hex()=='f8bde8db200098852000'
 assert [0x83f0e0,'blt',0x83f0b4] in refs['branches']
 real=[r for r in refs['branches'] if r[0]!=0x83f0e0]
 external=[r for r in real if not inside(r[0])]
 assert external==[[0x83f3a6,'bl',0x83f068]] and inside(0x83f3a6,retired)
 assert [r for r in real if r[2]==0x83f8e8]==[[0x83f0da,'bl',0x83f8e8]]
 # Fixed-point proof: every cross-function predecessor is either in the
 # approved dead calculation ranges or in a function already proved dead.
 dead=[]
 while True:
  added=[]
  for x,z in SPANS:
   if (x,z) in dead:continue
   incoming=[a for a,_,t in real if x<=t<z and not x<=a<z]
   if incoming and all(inside(a,retired+dead) for a in incoming):added.append((x,z))
  if not added:break
  dead.extend(added)
 assert set(dead)==set(SPANS)
 # Keep the emitter pool: it is an unchanged guard in the accepted676 proposal.
 assert any(p['address']=='0x83f0e0' and p['expected']=='e8db200098852000' for p in prior['source_guards'])
 ranges=[dict(start=hex(a),end_exclusive=hex(z),bytes=z-a,sha256=sha(raw[a-BIAS:z-BIAS])) for a,z in SPANS]
 stubs=[dict(address=hex(a),expected=raw[a-BIAS:a-BIAS+2].hex(),optional_replacement='7047',meaning='BX LR preserves inputR0; not ABI-equivalent to the original variable result; no observed live return consumer after guard retirement',interior_start=hex(a+2),end_exclusive=hex(z),raw_bytes=z-a-2,start4_bytes=z-((a+5)&~3)) for a,z in SPANS]
 result=dict(stock_sha256=STOCK,checker_sha256=sha(Path(__file__).read_bytes()),prior_guard_contract_sha256=PRIOR,functions=[dict(entry='0x83f068',code_end='0x83f0e0',code_bytes=120,kept_pool='83f0e0..83f0e8,8B,pinned prior guard'),dict(entry='0x83f8e8',code_end='0x83f900',code_bytes=24,owned_pool='83f900..83f904,4B')],observed_references={k:[[hex(v) if isinstance(v,int) else v for v in row] for row in rows] for k,rows in refs.items()},literal_consumers={hex(a):[hex(x) for x in users] for a,users in pool_uses.items()},data_false_branch=dict(address='0x83f0e0',word='0x20dbe8',decoded_target='0x83f0b4',actual_pool=True),observed_dead_fixed_point=[[hex(a),hex(z)] for a,z in dead],maximal_whole_ranges=ranges,maximal_whole_code_and_owned_pool_bytes=148,optional_retained_entry_plan=stubs,optional_stub_interior_raw_bytes=sum(x['raw_bytes'] for x in stubs),optional_stub_start4_bytes=sum(x['start4_bytes'] for x in stubs),neighbor_guards=[dict(address=hex(a),expected=raw[a-BIAS:a-BIAS+n].hex()) for a,n in ((0x83f064,4),(0x83f0e0,8),(0x83f8e4,4),(0x83f904,8))],required_retained=['Independent83f8bc/83ebd0,shared driver,all numeric helpers,mixed storage,drains/cadence/totals.','Emitter83f0e0..83f0e8 literal pool stays pinned; no extra8B counted.'],preconditions=['Exact approved48B/20B guard replacements installed before execution; their own ingress/source qualification remains required.','Root reviews whole-entry reuse versus optional2B BXLR entries; neither option is production approved.','Actual final linked code must introduce no new entry/interior/pointer/PC-load/ADR references into the selected ranges.'],sample_nonexecution_used_as_unreachability=False,static_limit='Observed whole-image halfword direct branch/ADR/PC-load encodings and all byte-aligned32-bit address words only; arbitrary computed ingress not globally disproved.',qualified_for_packing=False,qualified_reclaim_bytes=0,root_review_required=True,canonical_changes=False,firmware_output_created=False,flash_ready=False)
 assert sha(prior_path.read_bytes())==PRIOR
 (HERE/'unreachable-checks.json').write_text(json.dumps(result,indent=2)+'\n')
 print('PASS:2-leaf observed transitive closure;148B whole-code/owned-pool potential,optional BXLR interiors144raw/140start4;prior pool retained;no approval')
if __name__=='__main__':main()
