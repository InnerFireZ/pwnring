#!/usr/bin/env python3
"""Finite synchronous config-family ownership; only defaults is a new body."""
from pathlib import Path
import hashlib,json,struct
from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB,CS_MODE_MCLASS
from unicorn import Uc,UC_ARCH_ARM,UC_MODE_THUMB,UC_MODE_MCLASS,UC_HOOK_CODE,UC_HOOK_MEM_WRITE
from unicorn.arm_const import *
HERE=Path(__file__).resolve().parent;ROOT=HERE.parents[3];BASE=ROOT/'analysis/r11c-1304-stock';BIAS=0x825fb0
PIN='2d0f480efde36a17bdd1896020fff2a4f2b3105da72077b1d0b9664a29aaf1c2'
UNITS={'scalar0':(0x83ae10,0x83ae18),'scalar12':(0x83ae1e,0x83ae24),'orientation':(0x83adf8,0x83ae0a),'brightness':(0x83ae2a,0x83ae5c),'bulk':(0x83ae8e,0x83aeda),'defaults':(0x83b29e,0x83b2c8)}
SAVED=[UC_ARM_REG_R4,UC_ARM_REG_R5,UC_ARM_REG_R6,UC_ARM_REG_R7,UC_ARM_REG_R8,UC_ARM_REG_R9,UC_ARM_REG_R10,UC_ARM_REG_R11]
def sha(b):return hashlib.sha256(b).hexdigest()
def owner(a):return next((n for n,(x,z) in UNITS.items() if x<=a<z),None)
def main():
 raw=(ROOT/'firmware/original/R11C_1304/RT11C_1.00.17_251215.bin').read_bytes();assert sha(raw)==PIN
 frozen_path=HERE.parent/'wrappers/source-checkpoint.json';frozen_before=frozen_path.read_bytes();frozen=json.loads(frozen_before)
 assert all(sha((frozen_path.parent/n).read_bytes())==pin for n,pin in frozen['files'].items())
 writer_path=BASE/'display-transport-port/writer-closure-review/writer-checks.json';writer=json.loads(writer_path.read_text())
 bulk_path=BASE/'display-transport-port/resource-gate-review/resource-checks.json';bulk=json.loads(bulk_path.read_text())
 scalar_path=BASE/'display-transport-port/model-producer-review/alias-closure/chunk3-checks.json';scalar=json.loads(scalar_path.read_text())
 for name,units in [('orientation',writer['new_functions']),('brightness',writer['new_functions']),('bulk',bulk['selected_application_functions']),('scalar0',scalar['five_functions']),('scalar12',scalar['five_functions'])]:
  a,z=UNITS[name];prior=next(x for x in units if x['start']==hex(a));assert prior['end_exclusive']==hex(z) and prior['sha256']==sha(raw[a-BIAS:z-BIAS])
 md=Cs(CS_ARCH_ARM,CS_MODE_THUMB|CS_MODE_MCLASS);references={k:[] for k in ('branches','words','adr','pc_loads')}
 for off in range(len(raw)):
  a=BIAS+off
  if off+4<=len(raw):
   w=struct.unpack_from('<I',raw,off)[0]
   if owner(w&~1):references['words'].append([a,w])
  if off<0x450 or a&1 or off+4>len(raw):continue
  h=struct.unpack_from('<H',raw,off)[0]
  if h&0xf800 in (0xa000,0x4800):
   target=((a+4)&~3)+4*(h&255)
   if owner(target):references['adr' if h&0xf800==0xa000 else 'pc_loads'].append([a,target])
  i=next(md.disasm(raw[off:off+4],a),None)
  if i and i.mnemonic.startswith('b') and i.mnemonic not in ('bx','blx','bics','bkpt') and i.op_str.startswith('#'):
   target=int(i.op_str[1:],16)
   if owner(target):references['branches'].append([a,i.mnemonic,target])
 assert not references['words'] and not references['adr'] and not references['pc_loads']
 incoming={n:[] for n in UNITS};external_interiors=[]
 for a,kind,t in references['branches']:
  name=owner(t)
  if owner(a)==name:continue
  incoming[name].append(a)
  if t!=UNITS[name][0]:external_interiors.append([a,kind,t])
 expected={'scalar0':[0x83ae9a],'scalar12':[0x82c074],'orientation':[0x83aeb0,0x83b2b6],'brightness':[0x83aea0,0x83b2b0],'bulk':[0x82acac],'defaults':[0x8272b0]}
 assert incoming==expected and not external_interiors
 for name in ('scalar0','brightness','orientation'):assert all(owner(a) in ('bulk','defaults') for a in incoming[name])
 # Only this defaults body is newly inspected. Its three opaque callees stay opaque.
 a,z=UNITS['defaults'];body=raw[a-BIAS:z-BIAS];ins=list(md.disasm(body,a));assert sum(i.size for i in ins)==42
 calls=[[i.address,int(i.op_str[1:],16)] for i in ins if i.mnemonic=='bl']
 assert calls==[[0x83b2b0,0x83ae2a],[0x83b2b6,0x83adf8],[0x83b2ba,0x83b6d4],[0x83b2be,0x83b32a],[0x83b2c2,0x83adf4]]
 assert struct.unpack_from('<I',raw,0x83b2c8-BIAS)[0]==0x20dbc0
 assert raw[0x83b29e-BIAS:0x83b2ae-BIAS].hex()=='10b50948012101700321417000210173'
 cases=[]
 for pattern in (0,0xa5):
  for page in (3,1):
   c=Uc(UC_ARCH_ARM,UC_MODE_THUMB|UC_MODE_MCLASS);c.mem_map(0x820000,0x30000);c.mem_write(BIAS,raw);c.mem_map(0x200000,0x10000);c.mem_map(0x1000,0x1000)
   if page==1:c.mem_write(0x83b2a6,bytes.fromhex('0121')) # Existing approved default-page patch, RAM fixture only.
   c.mem_write(0x20dbb8,bytes([pattern])*40);c.mem_write(0x202f80,b'\x5a'*32);c.mem_write(0x203000,b'\xa6'*32)
   before=[0x12340000+k for k in range(8)]
   for r,v in zip(SAVED,before):c.reg_write(r,v)
   c.reg_write(UC_ARM_REG_SP,0x203000);c.reg_write(UC_ARM_REG_LR,0x1001)
   stores=[];opaque=[]
   def code(cpu,pc,n,u):
    if pc==0x1000:cpu.emu_stop();return
    if pc in (0x82c7c2,0x83b6d4,0x83b32a,0x83adf4):
     opaque.append(dict(target=hex(pc),r0=hex(cpu.reg_read(UC_ARM_REG_R0)),config=bytes(cpu.mem_read(0x20dbc0,18)).hex()))
     cpu.reg_write(UC_ARM_REG_R0,pattern);cpu.reg_write(UC_ARM_REG_PC,cpu.reg_read(UC_ARM_REG_LR));return
    assert owner(pc) in ('defaults','brightness','orientation'),hex(pc)
   def write(cpu,access,addr,n,v,u):
    if 0x202fa0<=addr and addr+n<=0x203000:return
    assert 0x20dbc0<=addr and addr+n<=0x20dbd2
    stores.append(dict(pc=hex(cpu.reg_read(UC_ARM_REG_PC)),address=hex(addr),size=n,value=v))
   c.hook_add(UC_HOOK_CODE,code);c.hook_add(UC_HOOK_MEM_WRITE,write);c.emu_start(a|1,0,count=500)
   assert c.reg_read(UC_ARM_REG_PC)==0x1000 and c.reg_read(UC_ARM_REG_SP)==0x203000 and [c.reg_read(r) for r in SAVED]==before
   assert bytes(c.mem_read(0x202f80,32))==b'\x5a'*32 and bytes(c.mem_read(0x203000,32))==b'\xa6'*32
   assert [(x['pc'],x['address'],x['size']) for x in stores]==[('0x83b2a4','0x20dbc0',1),('0x83b2a8','0x20dbc1',1),('0x83b2ac','0x20dbcc',1),('0x83ae4e','0x20dbc2',1),('0x83ae52','0x20dbc3',1),('0x83ae58','0x20dbc4',1),('0x83adfc','0x20dbc5',1),('0x83ae00','0x20dbc8',4)]
   assert [x['value'] for x in stores[:3]]==[1,page,0]
   assert [x['target'] for x in opaque]==['0x82c7c2','0x83b6d4','0x83b32a','0x83adf4']
   assert bytes(c.mem_read(0x20dbb8,8))==bytes([pattern])*8 and bytes(c.mem_read(0x20dbd2,14))==bytes([pattern])*14
   cases.append(dict(pattern=pattern,default_page=page,native_config_stores=stores,opaque_calls=opaque,saved_registers_sp_canaries_preserved=True))
 assert frozen_path.read_bytes()==frozen_before and all(sha((frozen_path.parent/n).read_bytes())==pin for n,pin in frozen['files'].items())
 result=dict(stock_sha256=PIN,checker_sha256=sha(Path(__file__).read_bytes()),reused_receipts={str(p.relative_to(ROOT)):sha(p.read_bytes()) for p in (writer_path,bulk_path,scalar_path)},new_function=dict(start=hex(a),end_exclusive=hex(z),bytes=42,sha256=sha(body),instructions=[f'{i.address:08x}: {i.bytes.hex()} {i.mnemonic} {i.op_str}' for i in ins],calls=[[hex(p),hex(t)] for p,t in calls]),observed_references={k:[[hex(v) if isinstance(v,int) else v for v in row] for row in rows] for k,rows in references.items()},cross_function_incoming={k:[hex(x) for x in v] for k,v in incoming.items()},external_interior_ingress=[],three_transaction_owners=['0x83ae8e bulk,entire invocation','0x83b29e defaults,every invocation','0x83ae1e standalone scalar12'],separate_scalar0_orientation_brightness_hooks_required_for_observed_family=False,finite_synchronous_family_covered=True,default_cases=cases,defaults_cold_only_assumed=False,opaque_default_helpers_not_expanded=['83b6d4','83b32a','83adf4'],required_consumer_rule='Keep owner active across entire bulk/defaults body and opaque calls; orientation notification is not commit. Defer/re-read coherently after commit.',implementation_preconditions=['Preserve existing approved83b2a6 default-page1 patch.','Do not reset revision state on ordinary defaults calls; genuine boot ownership remains separate.','Qualify actual bulk/default entry+return adapters and final code references; none implemented here.'],limits=['Finite observed direct/ADR/PC-load/all-byte-pointer family only;computed ingress/arbitrary aliases/DMA/NMI are not globally disproved.','Opaque helpers remain unchanged;no claim about their internal/asynchronous effects or caller context.','No protected caller body followed;caller-provided serializer/formatter buffers retain their existing disjointness requirement.'],scalar_prototypes_unchanged=True,scalar_checkpoint_sha256=sha(frozen_before),hooks_added=False,allocation_performed=False,canonical_changes=False,device_calls=0,flash_ready=False)
 (HERE/'coverage-checks.json').write_text(json.dumps(result,indent=2)+'\n')
 print('PASS:targeted full-family ingress closure;4 defaults fixtures;bulk+every-default+scalar12 cover observed synchronous writes;no hooks/prototype edits')
if __name__=='__main__':main()
