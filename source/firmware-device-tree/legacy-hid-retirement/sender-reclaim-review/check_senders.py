#!/usr/bin/env python3
"""Five already-retired HID senders: exact closure, cold ABI and NEW poisoned cold comparison."""
from pathlib import Path
import hashlib,json,struct,sys
from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
from unicorn import UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE
from unicorn.arm_const import *
HERE=Path(__file__).resolve().parent;PARENT=HERE.parent;BASE=PARENT.parent;ROOT=BASE.parents[1]
sys.dont_write_bytecode=True;sys.path.insert(0,str(PARENT));import check_cold_init as cold
PIN='2d0f480efde36a17bdd1896020fff2a4f2b3105da72077b1d0b9664a29aaf1c2'
CONTRACT_PIN='f1da2f8127b665902f46bb454106317a9abf2ae3d9c8fbf83a8e217d0a9c2f27'
BIAS=0x825fb0;LO,HI=0x829cec,0x829dfc
REGIONS=[(0x829cec,0x829d22),(0x829d22,0x829d4c),(0x829d4c,0x829d9a),(0x829d9a,0x829dc4),(0x829dc4,0x829dec)]
PATCHES=[(a,bytes.fromhex('7047')) for a,_ in REGIONS[:4]]+[(0x829dc4,bytes.fromhex('00207047'))]
RANGES=[(a+len(p),REGIONS[i+1][0] if i<4 else HI) for i,(a,p) in enumerate(PATCHES)]
REGS=[UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_R2,UC_ARM_REG_R3,UC_ARM_REG_R4,UC_ARM_REG_R5,UC_ARM_REG_R6,UC_ARM_REG_R7,UC_ARM_REG_R8,UC_ARM_REG_R9,UC_ARM_REG_R10,UC_ARM_REG_R11,UC_ARM_REG_R12]
MD=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
def sha(b):return hashlib.sha256(b).hexdigest()
def intersects(a,n):return any(a<z and a+n>x for x,z in RANGES)
def install(cpu):
 for a,z in RANGES:cpu.mem_write(a,b'\xa5'*(z-a))
 for a,b in PATCHES:cpu.mem_write(a,b)
 def read(c,access,a,n,value,ignored):assert not intersects(a,n),'Poisoned sender data read '+hex(a)
 def code(c,a,n,ignored):assert not intersects(a,n),'Poisoned sender execution '+hex(a)
 cpu.hook_add(UC_HOOK_MEM_READ,read);cpu.hook_add(UC_HOOK_CODE,code)

def references(raw):
 branches=[];words=[];adrs=[];loads=[]
 for off in range(len(raw)):
  a=BIAS+off
  if off+4<=len(raw):
   w=struct.unpack_from('<I',raw,off)[0]
   if LO<=w&~1<HI:words.append([a,w])
  if off<0x450 or a&1 or off+2>len(raw):continue
  h=struct.unpack_from('<H',raw,off)[0];i=next(MD.disasm(raw[off:off+4],a),None)
  if h&0xf800==0xa000:
   t=((a+4)&~3)+(h&255)*4
   if LO<=t<HI:adrs.append([a,t])
  if i and i.mnemonic.startswith('b') and i.mnemonic not in ('bx','blx','bkpt','bics') and i.op_str.startswith('#'):
   t=int(i.op_str[1:],16)
   if LO<=t<HI:branches.append([a,i.mnemonic,t])
  if i and i.mnemonic in ('ldr','ldr.w') and '[pc, #' in i.op_str:
   t=((a+4)&~3)+int(i.op_str.split('#')[1].split(']')[0],0)
   if 0x829dec<=t<HI:loads.append([a,t])
 return dict(branch_encodings=branches,address_words_at_any_byte_alignment=words,adr_encodings=adrs,pool_literal_consumers=loads)

def abi(raw,ram,boot,entry,value,flags,patched,wrong_zero=False,missing=False):
 # Reuse the existing pinned application setup only; no ROM/service call executes in these cases.
 sys.path.insert(0,str(BASE/'platform-port'));import check_stock_ports as stock
 cpu=stock.setup(raw,ram,boot);cpu.mem_write(0x20db9a,b'\0\0');cpu.mem_write(0x209beb,b'\xff')
 cpu.mem_write(0x202000,b'\x6d'*64);state=bytes(cpu.mem_read(0x20db98,24));payload=bytes(cpu.mem_read(0x202000,64))
 cpu.mem_write(0x202fc0,b'\x5a'*32);cpu.mem_write(0x203000,b'\xa6'*32)
 before=[value]+[0x12340000+i for i in range(1,13)]
 for r,v in zip(REGS,before):cpu.reg_write(r,v)
 cpu.reg_write(UC_ARM_REG_APSR,flags);cpu.reg_write(UC_ARM_REG_SP,0x203000);cpu.reg_write(UC_ARM_REG_LR,0x1001)
 if patched:install(cpu)
 if wrong_zero:cpu.mem_write(entry,bytes.fromhex('00207047'))
 if missing:cpu.mem_write(entry,raw[entry-BIAS:entry-BIAS+2])
 def hook(c,a,n,ignored):
  if a==0x1000:c.emu_stop();return
  assert entry<=a<next(z for x,z in REGIONS if x==entry),'Unexpected sender helper '+hex(a)
 def write(c,access,a,n,v,ignored):assert 0x202fe0<=a and a+n<=0x203000,'Cold sender wrote outside scratch stack'
 cpu.hook_add(UC_HOOK_CODE,hook);cpu.hook_add(UC_HOOK_MEM_WRITE,write)
 cpu.emu_start(entry|1,0x1000,count=100)
 expected=before.copy();expected[0]=0 if entry==0x829dc4 else value
 assert cpu.reg_read(UC_ARM_REG_PC)==0x1000 and cpu.reg_read(UC_ARM_REG_SP)==0x203000 and cpu.reg_read(UC_ARM_REG_LR)==0x1001
 assert [cpu.reg_read(r) for r in REGS]==expected,'Cold return/register ABI mismatch'
 assert bytes(cpu.mem_read(0x202fc0,32))==b'\x5a'*32 and bytes(cpu.mem_read(0x203000,32))==b'\xa6'*32
 assert bytes(cpu.mem_read(0x20db98,24))==state and bytes(cpu.mem_read(0x202000,64))==payload
 return dict(entry=hex(entry),incoming_r0=hex(value),returned_r0=hex(expected[0]),initial_nzcv=hex(flags),returned_nzcv=hex(cpu.reg_read(UC_ARM_REG_APSR)&0xf0000000),retained_stub=patched,passed=True)

def main():
 original=ROOT/'firmware/original/R11C_1304/RT11C_1.00.17_251215.bin';raw=original.read_bytes();assert sha(raw)==PIN
 read=lambda a,n:raw[a-BIAS:a-BIAS+n]
 prerequisite=PARENT/'retirement-contract.json';assert sha(prerequisite.read_bytes())==CONTRACT_PIN
 old_path=BASE/'gesture-reclaim-review/reclaim-checks.json';old=json.loads(old_path.read_text());assert old['sha256']==PIN
 # Check1: five complete code boundaries and complete observed aligned branch/ADR + byte-word/literal closure.
 for (a,z),f in zip(REGIONS,old['functions']):
  assert int(f['start'],16)==a and int(f['end_exclusive'],16)==z and sha(read(a,z-a))==f['sha256']
  ins=list(MD.disasm(read(a,z-a),a));assert sum(i.size for i in ins)==z-a and ins[-1].mnemonic=='pop' and 'pc' in ins[-1].op_str
  assert all(i.size==2 or i.mnemonic=='bl' for i in ins)
 for (a,data),expected in zip(PATCHES,('1fb5','1fb5','1fb5','0eb5','0eb50c48')):
  assert read(a,len(data)).hex()==expected
  ins=list(MD.disasm(data,a));assert ins[-1].mnemonic=='bx' and ins[-1].op_str=='lr'
 assert [struct.unpack('<I',read(a,4))[0] for a in range(0x829dec,HI,4)]==[0x20db9a,0x209bcc,0x209beb,0x20db9b]
 refs=references(raw);assert not refs['address_words_at_any_byte_alignment'] and not refs['adr_encodings']
 external=[x for x in refs['branch_encodings'] if not LO<=x[0]<HI]
 expected=sorted([[int(a,16),'bl',int(f['start'],16)] for f in old['functions'] for a in f['direct_bl_encodings']])
 assert external==expected and len(external)==12
 internal=[x for x in refs['branch_encodings'] if LO<=x[0]<0x829dec]
 assert len(internal)==8 and all(any(a<=x[0]<z and a<=x[2]<z for a,z in REGIONS) for x in internal)
 false=[x for x in refs['branch_encodings'] if 0x829dec<=x[0]<HI]
 assert false==[[0x829dec,'blt',0x829d24],[0x829df8,'blt',0x829d32]]
 assert refs['pool_literal_consumers']==[[int(v['instruction'],16),int(v['literal'],16)] for v in old['pool_pc_load_candidates']]
 assert len(refs['pool_literal_consumers'])==15 and all(intersects(a,2) or any(p<=a<p+len(data) for p,data in PATCHES) for a,_ in refs['pool_literal_consumers'])
 snippets=[]
 for a,_,target in external:
  ins=list(MD.disasm(read(a,12),a));assert ins[0].mnemonic=='bl' and ins[0].op_str==f'#{target:#x}'
  # Known post-call paths return, overwrite flags or call another sender; no conditional flag consumer.
  post=[i for i in ins[1:] if i.address<a+8]
  assert not any(i.mnemonic.startswith('b') and i.mnemonic not in ('b','bl','bx','blx','bkpt','bics') for i in post)
  snippets.append(dict(call=hex(a),target=hex(target),bytes=read(a,12).hex(),post=[i.mnemonic+' '+i.op_str for i in post]))
 assert read(0x838688,2)==bytes.fromhex('0ae0') and next(MD.disasm(read(0x8386a0,2),0x8386a0)).mnemonic=='movs'
 # Check2: exact cold failure ABI; condition flags are caller-clobbered, never claimed preserved.
 sys.path.insert(0,str(BASE/'platform-port'));import check_stock_ports as stock
 stock.validate(raw);ram,boot,_=stock.initialize(raw);cases=[]
 for entry,_ in REGIONS:
  for value in (0,1,0x12345678,0x80000000,0xffffffff):
   for flags in (0,0xf0000000):
    for patched in (False,True):cases.append(abi(raw,ram,boot,entry,value,flags,patched))
 negative=0
 for entry,_ in REGIONS[:4]:
  try:abi(raw,ram,boot,entry,0x12345678,0,False,wrong_zero=True)
  except AssertionError as e:assert 'ABI mismatch' in str(e);negative+=1
  else:raise AssertionError('Blanket zero-return was accepted')
 try:abi(raw,ram,boot,LO,1,0,True,missing=True)
 except AssertionError as e:assert 'Poisoned sender execution' in str(e);negative+=1
 else:raise AssertionError('Missing retained entry stub accepted')
 # Check3: NEW delta-only cold comparison with all sender interiors/pool poisoned.
 pages,evidence=cold.registration.captured_pages();cold_cases=[]
 for fill in (b'\xa5',b'\x5a\x17\x8e\xc3'):
  baseline=cold.Cold(raw,pages,True,fill,0,6);changed=cold.Cold(raw,pages,True,fill,0,6);install(changed.cpu)
  for f in (baseline,changed):
   f.cold()
   for entry,_ in REGIONS:assert f.invoke(entry,0x12345678,0x11223344,0x87654321,0xdeadbeef)==(0 if entry==0x829dc4 else 0x12345678)
  assert baseline.read(cold.ram.GLOBAL_START,cold.ram.GLOBAL_END-cold.ram.GLOBAL_START)==changed.read(cold.ram.GLOBAL_START,cold.ram.GLOBAL_END-cold.ram.GLOBAL_START)
  assert baseline.read(cold.registration.TABLE,168)==changed.read(cold.registration.TABLE,168)
  assert baseline.registrations==changed.registrations and baseline.opaque==changed.opaque
  assert changed.read(0x209beb,1)==b'\xff' and changed.read(0x20db9a,2)==b'\0\0' and not changed.send_calls
  cold_cases.append(dict(fill=fill.hex(),app_globals_registry_order_and_heap_redzones_preserved=True,legacy_id255_flags_zero=True,poison_reads_or_execution=0,sender_entries_exercised=5,passed=True))
 ranges=[dict(start=hex(a),end_exclusive=hex(z),bytes=z-a,file_offset=hex(a-BIAS),sha256=sha(read(a,z-a))) for a,z in RANGES]
 guards=[dict(address=hex(a),expected=read(a,n).hex()) for a,n in [(LO-4,4),(HI,8),(0x83a934,48),(0x83c0d2,32)]]
 for g in guards:
  a=int(g['address'],16);data=bytes.fromhex(g['expected']);assert changed.read(a,len(data))==data
 result=dict(stock_sha256=PIN,qualification_scope='Cold-only original retired mouse/digitizer/consumer senders; preserve shared/custom keyboard send and all non-report actions',qualified_for_offline_packing_tests=True,requires_root_review=True,
  overwrite_ranges=ranges,raw_capacity_bytes=sum(z-a for a,z in RANGES),capacity_if_each_start_aligned4=sum(z-((a+3)&~3) for a,z in RANGES),capacity_at_four_byte_alignment=sum((z-((a+3)&~3))&~3 for a,z in RANGES),
  required_disable_patches=[dict(address=hex(a),expected=read(a,len(data)).hex(),replacement=data.hex(),return_abi='R0=0' if a==0x829dc4 else 'preserve incoming R0',nzcv='caller-clobbered; not guaranteed') for a,data in PATCHES],
  prerequisite_contract_sha256=CONTRACT_PIN,requires_existing_registration_stub='83a964:3eb51549->ff207047',requires_legacy_service_id255_and_cold_subscription_flags_zero=True,
  unchanged_neighbor_guards=guards,shared_sender_and_adjacent_generic_preserved=True,reference_closure=refs,external_entry_call_snippets=snippets,
  abi_executions=cases,abi_comparison_pairs=len(cases)//2,negative_stub_controls=negative,new_poisoned_cold_cases=cold_cases,
  source_sha256={str(p.relative_to(ROOT)):sha(p.read_bytes()) for p in (Path(__file__),PARENT/'check_cold_init.py',old_path,prerequisite)},
  reused_cold_fixture_boundaries='Existing pinned public registration/capacity fixture with unchanged copy/clear/allocator/builtin/feature/auxiliary/final-subhelper substitutes; no new ROM analysis or captures',
  static_limit='Observed byte-aligned pointer words and halfword branch/ADR/PC-load encodings closed; arbitrary computed interior references not globally disproved. Condition flags are caller-clobbered.',
  live_hotpatch_qualified=False,hardware_tested=False,canonical_changes=False,firmware_image_created=False,flash_ready=False)
 assert sha(original.read_bytes())==PIN
 (HERE/'sender-contract.json').write_text(json.dumps(result,indent=2)+'\n')
 (HERE/'five-senders.txt').write_text('\n'.join(f'{i.address:08x} {i.bytes.hex():8} {i.mnemonic:7} {i.op_str}' for a,z in REGIONS for i in MD.disasm(read(a,z-a),a))+'\n')
 print(json.dumps(dict(raw_bytes=result['raw_capacity_bytes'],conservative_aligned_bytes=result['capacity_at_four_byte_alignment'],abi_executions=len(cases),comparison_pairs=len(cases)//2,negative_controls=negative,new_cold_comparisons=len(cold_cases),flash_ready=False)))
if __name__=='__main__':main()
