#!/usr/bin/env python3
"""Ordinary source mutator/order trace; no hooks installed or peripheral calls."""
from pathlib import Path
import hashlib,importlib.util,json,struct
from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
from unicorn import UC_HOOK_CODE,UC_HOOK_MEM_WRITE
from unicorn.arm_const import UC_ARM_REG_PC,UC_ARM_REG_LR
HERE=Path(__file__).resolve().parent;BIAS=0x825fb0
spec=importlib.util.spec_from_file_location('producer_fixture',HERE.parent/'check_native_transport.py');f=importlib.util.module_from_spec(spec);spec.loader.exec_module(f)
FUNCTIONS=[(0x83b1a8,0x83b26a,'menu page/cancel mutation'),(0x83afe6,0x83b184,'periodic owner mutation'),(0x828cda,0x828cf6,'charging bit setter'),(0x838aca,0x838b24,'two-record native publisher'),(0x83af84,0x83afc4,'measurement control')]
def sha(b):return hashlib.sha256(b).hexdigest()
def main():
 raw=f.ORIGINAL.read_bytes();assert sha(raw)==f.PIN;read=lambda a,n:raw[a-BIAS:a-BIAS+n]
 ram,boot,_=f.stock.initialize(raw);md=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
 targets={a for a,_,_ in FUNCTIONS}|{0x83afc4,0x83b29e};refs={a:dict(branches=[],words=[]) for a in targets}
 bases={0x20dbc0,0x209a9c};words={};loads=[]
 for off in range(len(raw)-3):
  a=BIAS+off;v=struct.unpack_from('<I',raw,off)[0]
  if v in bases:words[a]=v
  for t in targets:
   if v in(t,t|1):refs[t]['words'].append(hex(a))
  if off<0x450 or off&1:continue
  i=next(md.disasm(raw[off:off+4],a),None)
  if i and i.mnemonic in('b','bl'):
   for t in targets:
    if i.op_str==f'#{hex(t)}':refs[t]['branches'].append(hex(a))
 # Literal reference inventory only; no consumer body is followed by this scan.
 for off in range(0x450,len(raw)-3,2):
  a=BIAS+off;i=next(md.disasm(raw[off:off+4],a),None)
  if i and i.mnemonic=='ldr' and '[pc, #' in i.op_str:
   p=((a+4)&~3)+int(i.op_str.split('#')[1].split(']')[0],0)
   if p in words:loads.append(dict(load=hex(a),literal=hex(p),base=hex(words[p])))
 def setup(charge=0,page=2,saved=2,active=0,mode=0,count=0):
  c=f.stock.setup(raw,ram,boot);guard=f.seed(c);events=[];c.mem_write(0x20dbb0,bytes(48));c.mem_write(0x20d82e,bytes(12))
  c.mem_write(0x209aa4,bytes([charge]));c.mem_write(0x20dbc0,bytes([1,page,2,3,21,0,0,0])+struct.pack('<I',0x845e61))
  c.mem_write(0x20dbb4,bytes([count,active,mode,0,80,saved]))
  def hook(cpu,a,size,user):
   if a==0x1000:cpu.emu_stop();return
   if a==0x838aca:events.append(dict(kind='publish_entry',cause=cpu.reg_read(f.REGS[0]),page_arg=cpu.reg_read(f.REGS[1])))
   if a==0x3f848:
    d,s,n=[cpu.reg_read(r) for r in f.REGS[:3]];assert n==6
    events.append(dict(kind='record_copy',src=hex(s),dest=hex(d),bytes=n));cpu.mem_write(d,bytes(cpu.mem_read(s,n)));f.returned(cpu);return
   values={0x8279f2:123456,0x8358b4:0,0x8358f6:0,0x835906:0}
   if a in values:f.returned(cpu,values[a]);return
   if a in (0x82c7c2,0x827128,0x833dca,0x833db0,0x829cbc):
    events.append(dict(kind='boundary',pc=hex(a),args=[cpu.reg_read(r) for r in f.REGS[:2]]));f.returned(cpu);return
   if a==0x83af72:events.append(dict(kind='frame_capture'));f.returned(cpu);return
   assert a not in (0x83b3f6,0x83b39c,0x83b2d4,0x83b2fa,0x83b32a),hex(a)
   if a<0x40000:raise AssertionError('Unexpected external '+hex(a))
  def store(cpu,access,a,size,value,user):
   if a in (0x20dbc1,0x20dbb5,0x20dbb6,0x209aa4) or 0x20d82e<=a<0x20d83a:
    events.append(dict(kind='store',pc=hex(cpu.reg_read(UC_ARM_REG_PC)),address=hex(a),size=size,value=value))
  c.hook_add(UC_HOOK_CODE,hook);c.hook_add(UC_HOOK_MEM_WRITE,store)
  return c,guard,events
 charge_cases=[]
 for old,arg in [(0xa4,0),(0xa4,1),(0xa5,2),(0xa4,3)]:
  c,g,e=setup(charge=old);f.stock.call(c,0x828cda,arg);f.preserved(c,g)
  assert c.mem_read(0x209aa4,1)[0]==((old&254)|(arg&1))
  assert [(x['pc'],x['address']) for x in e if x['kind']=='store']==[('0x828cec','0x209aa4')]
  assert e[-1]['kind']=='boundary' and e[-1]['pc']=='0x82c7c2' and e[-1]['args'][0]==12
  charge_cases.append(dict(old_byte=old,input=arg,new_byte=c.mem_read(0x209aa4,1)[0],events=e,passed=True))
 menu_cases=[]
 for page,saved,action,charge in [(1,1,17,0),(2,2,5,0),(5,5,2,0),(2,5,15,0),(12,12,17,0),(2,2,17,1)]:
  c,g,e=setup(page=page,saved=saved,active=1,mode=3,charge=charge);f.stock.call(c,0x83b1a8,action);f.preserved(c,g)
  stores=[x for x in e if x['kind']=='store'];pubs=[x for x in e if x['kind']=='publish_entry']
  assert len(pubs)==int(not charge)
  if not charge:
   assert stores[0]['pc']=='0x83b1ba' and stores[0]['address']=='0x20dbb5'
   assert e.index(stores[0])<e.index(pubs[0])
   page_stores=[x for x in stores if x['address']=='0x20dbc1']
   if page_stores:assert e.index(page_stores[-1])<e.index(pubs[0])
  else:assert not stores
  menu_cases.append(dict(current=page,saved=saved,action=action,charging=charge,result_page=c.mem_read(0x20dbc1,1)[0],events=e,passed=True))
 assert menu_cases[4]['result_page']==12 and not any(x.get('address')=='0x20dbc1' for x in menu_cases[4]['events'])
 periodic_cases=[]
 for page,active,mode,count,charge in [(7,0,0,6,0),(3,0,3,0,0),(3,1,3,6,0),(3,1,3,0,1)]:
  c,g,e=setup(page=page,active=active,mode=mode,count=count,charge=charge);f.stock.call(c,0x83afe6);f.preserved(c,g)
  periodic_cases.append(dict(current=page,active=active,mode=mode,counter=count,charging=charge,events=e,passed=True))
 assert any(x.get('pc')=='0x83b074' and x.get('value')==7 for x in periodic_cases[0]['events'])
 assert any(x.get('pc')=='0x83b044' and x.get('value')==0 for x in periodic_cases[1]['events'])
 assert any(x.get('pc')=='0x83b088' and x.get('value')==0 for x in periodic_cases[2]['events'])
 assert any(x.get('pc')=='0x83afda' and x.get('value')==0 for x in periodic_cases[3]['events'])
 # Actual coalescing and shift: metadata must follow these record operations.
 c,g,e=setup();snapshots=[]
 for cause,page in [(15,2),(15,5),(17,1),(15,2)]:
  c.reg_write(UC_ARM_REG_LR,0x1001)
  f.stock.call(c,0x838aca,cause,page,0);f.preserved(c,g);snapshots.append(bytes(c.mem_read(0x20d82e,12)).hex())
 assert snapshots[0]=='0f0002000000000000000000' and snapshots[1]=='0f0005000000000000000000'
 assert snapshots[2]=='1100010000000f0005000000' and snapshots[3]=='0f0002000000110001000000'
 assert sum(x['kind']=='record_copy' for x in e)==2
 assert sum(x.get('pc')=='0x827128' for x in e)==3
 queue_events=e
 # Native menu/publisher ABA: final page+queue look unchanged, but two stores occurred.
 c,g,e=setup(page=2);f.stock.call(c,0x838aca,15,2,0);f.preserved(c,g)
 initial_queue=bytes(c.mem_read(0x20d82e,12));initial_page=c.mem_read(0x20dbc1,1)[0]
 for action in (5,2):
  c.reg_write(UC_ARM_REG_LR,0x1001);f.stock.call(c,0x83b1a8,action);f.preserved(c,g)
 assert bytes(c.mem_read(0x20d82e,12))==initial_queue and c.mem_read(0x20dbc1,1)[0]==initial_page
 assert [x['value'] for x in e if x.get('address')=='0x20dbc1']==[5,2]
 assert sum(x.get('pc')=='0x827128' for x in e)==1
 aba=dict(initial_final_page=initial_page,initial_final_queue=initial_queue.hex(),events=e,passed=True)
 # Exact existing cold default and stop sites, no new initializer/peripheral run.
 existing_pins={0x83b2a8:'4170',0x83afd8:'6070',0x83afda:'a070',0x83b044:'b570',0x83b074:'b070',0x83b088:'b570',0x83b1ba:'6870',0x83b210:'4c70',0x83b228:'4870',0x83b238:'4a70',0x83b240:'4b70',0x83b266:'4870'}
 for a,h in existing_pins.items():assert read(a,len(bytes.fromhex(h))).hex()==h,hex(a)
 inputs=[Path(__file__),HERE.parent/'model-ownership-review/model-checks.json',HERE.parent/'writer-closure-review/writer-checks.json',HERE.parent/'resource-gate-review/resource-checks.json']
 r=dict(stock_sha256=f.PIN,selected_functions=[dict(start=hex(a),end_exclusive=hex(z),role=role,sha256=sha(read(a,z-a)),references=refs[a]) for a,z,role in FUNCTIONS],
  existing_store_pins={hex(a):h for a,h in existing_pins.items()},literal_words={hex(a):hex(v) for a,v in words.items()},literal_load_inventory=loads,
  charge_cases=charge_cases,menu_cases=menu_cases,periodic_cases=periodic_cases,queue_case=dict(snapshots=snapshots,events=queue_events,passed=True),native_aba_case=aba,cases=16,
  reused_reference_entries={hex(a):v for a,v in refs.items() if a not in {x[0] for x in FUNCTIONS}},
  source_hashes={str(p):sha(p.read_bytes()) for p in inputs},
  substitutions=['Opaque time/mode/readiness getters return controlled values','Notification/wakeup/timer/sensor boundaries record arguments without executing implementation','ROM6-byte copy modeled exactly','Finalframe captured before peripheral'],
  all_alias_writers_closed=False,source_hooks_installed=False,canonical_changes=False,device_calls=0,flash_ready=False)
 (HERE/'producer-checks.json').write_text(json.dumps(r,indent=2)+'\n')
 print('PASS16 focused native mutator/order cases; alias/context closure remains explicit.')
if __name__=='__main__':main()
