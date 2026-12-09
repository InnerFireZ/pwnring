#!/usr/bin/env python3
"""Pinned stock17 display/UART/OTA ABI fixtures; no device, radio or patched image."""
from pathlib import Path
from datetime import datetime,timezone
import hashlib,importlib.util,json,struct,sys
from unicorn import UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE
from unicorn.arm_const import *
HERE=Path(__file__).resolve().parent;BASE=HERE.parent;ROOT=BASE.parents[1]
sys.path.insert(0,str(BASE))
spec=importlib.util.spec_from_file_location('stock_display_transport_setup',BASE/'platform-port/check_stock_ports.py');stock=importlib.util.module_from_spec(spec);spec.loader.exec_module(stock)
ORIGINAL=ROOT/'firmware/original/R11C_1304/RT11C_1.00.17_251215.bin'
PIN='2d0f480efde36a17bdd1896020fff2a4f2b3105da72077b1d0b9664a29aaf1c2'
REGS=[UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_R2,UC_ARM_REG_R3]
CALLEE=[UC_ARM_REG_R4,UC_ARM_REG_R5,UC_ARM_REG_R6,UC_ARM_REG_R7,UC_ARM_REG_R8,UC_ARM_REG_R9,UC_ARM_REG_R10,UC_ARM_REG_R11]
def returned(cpu,value=None):
 if value is not None:cpu.reg_write(UC_ARM_REG_R0,value)
 cpu.reg_write(UC_ARM_REG_PC,cpu.reg_read(UC_ARM_REG_LR))
def seed(cpu):
 for i,r in enumerate(CALLEE):cpu.reg_write(r,0x12340000+i)
 return bytes(cpu.mem_read(0x202d00,32))
def preserved(cpu,redzone):
 assert cpu.reg_read(UC_ARM_REG_SP)==0x203000
 assert [cpu.reg_read(r) for r in CALLEE]==[0x12340000+i for i in range(8)]
 assert bytes(cpu.mem_read(0x202d00,32))==redzone

def registrations(raw,ram,boot):
 results=[]
 for entry,table,slot,callbacks in [(0x82dc78,0x844f2c,0x209c10,[0x82dbdd,0x82dc07,0x82dc5b]),(0x82db62,0x844e68,0x209c0c,[0x82dac5,0x82daef,0x82db45])]:
  for success in [False,True]:
   cpu=stock.setup(raw,ram,boot);cpu.mem_write(slot,struct.pack('<I',0x12345679));before=bytes(cpu.mem_read(slot-4,12));red=seed(cpu);seen=[]
   def hook(c,a,size,user):
    if a==0x1000:c.emu_stop()
    elif a==0x83c008:
     p,t,n,read=[c.reg_read(r) for r in REGS];sp=c.reg_read(UC_ARM_REG_SP)
     write,cccd=struct.unpack('<II',bytes(c.mem_read(sp,8)))
     assert t==table and n==168 and [read,write,cccd]==callbacks
     seen.append({'table':hex(t),'bytes':n,'callbacks':[hex(v) for v in callbacks]})
     c.mem_write(p,b'\x37');returned(c,int(success))
    elif a==0x5aa8:returned(c)
    elif a<0x40000:raise AssertionError('Unexpected ROM '+hex(a))
   cpu.hook_add(UC_HOOK_CODE,hook);stock.call(cpu,entry,0x82d065)
   after=bytes(cpu.mem_read(slot-4,12));assert after[:4]==before[:4] and after[8:]==before[8:]
   assert int.from_bytes(after[4:8],'little')==(0x82d065 if success else 0x12345679)
   assert cpu.reg_read(UC_ARM_REG_R0)==(0x37 if success else 0xff)
   assert len(seen)==1;preserved(cpu,red)
   results.append({'entry':hex(entry),'registration_succeeded':success,'stored_slot':hex(slot),'seen':seen,'passed':True})
 return results

def writes(raw,ram,boot):
 results=[]
 for entry,handler in [(0x82dc06,0x82bd02),(0x82daee,0x82e376)]:
  for attr,length,pointer in [(2,16,0x202000),(2,244,0x202000),(2,256,0x202000),(7,16,0x202000),(9,16,0x202000),(2,0,0)]:
   cpu=stock.setup(raw,ram,boot);payload=bytes(range(256));cpu.mem_write(0x202000,payload);before=bytes(cpu.mem_read(0x201ffc,264))
   cpu.mem_write(0x203000,struct.pack('<III',length,pointer,0x202400));cpu.mem_write(0x202400,b'POST');seen=[];red=seed(cpu)
   def hook(c,a,size,user):
    if a==0x1000:c.emu_stop()
    elif a==handler:seen.append([c.reg_read(r) for r in REGS[:2]]);returned(c,0xdeadbeef)
    elif a==0x5aa8:returned(c)
    elif a<0x40000:raise AssertionError('Unexpected ROM '+hex(a))
   cpu.hook_add(UC_HOOK_CODE,hook);stock.call(cpu,entry,3,0x37,attr,2)
   expected_len=length if entry==0x82dc06 else length&255
   assert seen==([[pointer,expected_len]] if pointer and attr==2 else [])
   expected=0x40d if not pointer else (0x40a if attr not in [2,7] else 0)
   assert cpu.reg_read(UC_ARM_REG_R0)==expected,(hex(entry),attr,length,hex(cpu.reg_read(UC_ARM_REG_R0)),hex(expected))
   assert bytes(cpu.mem_read(0x201ffc,264))==before and bytes(cpu.mem_read(0x202400,4))==b'POST'
   preserved(cpu,red);results.append({'entry':hex(entry),'attribute':attr,'input_length':length,'pointer_nonnull':bool(pointer),'forwarded':seen,'return':hex(expected),'passed':True})
 return results

def notify(raw,ram,boot):
 results=[]
 for ready,index,scheduled,consumer in [(False,0,False,0),(True,0,False,0),(True,127,False,0),(True,3,True,0),(True,0,True,1)]:
  cpu=stock.setup(raw,ram,boot);packet=bytes(range(16));cpu.mem_write(0x202000,packet);before=bytes(cpu.mem_read(0x201ffc,24))
  cpu.mem_write(0x209bdd,bytes([2 if ready else 1]));cpu.mem_write(0x209c20,bytes([int(scheduled)]));cpu.mem_write(0x209c24,struct.pack('<H',index));cpu.mem_write(0x209c22,struct.pack('<H',consumer));dest=0x209c26+16*index
  region=bytes(cpu.mem_read(dest-4,24));copied=[];wake=[];red=seed(cpu)
  def hook(c,a,size,user):
   if a==0x1000:c.emu_stop()
   elif a==0x3f848:
    d,s,n=[c.reg_read(r) for r in REGS[:3]];assert (d,s,n)==(dest,0x202000,16)
    c.mem_write(d,bytes(c.mem_read(s,n)));copied.append([d,s,n]);returned(c)
   elif a==0x826898:
    p=c.reg_read(UC_ARM_REG_R0);assert bytes(c.mem_read(p,4))==struct.pack('<HH',14,13);wake.append(True);returned(c,1)
   elif a<0x40000:raise AssertionError('Unexpected ROM '+hex(a))
  cpu.hook_add(UC_HOOK_CODE,hook);stock.call(cpu,0x82df68,0x202000)
  after=bytes(cpu.mem_read(dest-4,24));expected_region=bytearray(region)
  if ready and index==0:struct.pack_into('<H',expected_region,2,(index+1)%128)
  assert after[:4]==expected_region[:4] and after[20:]==expected_region[20:]
  assert after[4:20]==(packet if ready else region[4:20])
  assert len(copied)==int(ready) and len(wake)==int(ready and not scheduled)
  assert int.from_bytes(cpu.mem_read(0x209c24,2),'little')==((index+1)%128 if ready else index)
  assert bytes(cpu.mem_read(0x201ffc,24))==before;preserved(cpu,red)
  assert int.from_bytes(cpu.mem_read(0x209c22,2),'little')==consumer
  results.append({'consumer_index':consumer,'producer_equals_consumer_after':((index+1)%128 if ready else index)==consumer,'link_ready':ready,'producer_index':index,'already_scheduled':scheduled,'input_copied_before_return':ready,'wake_count':len(wake),'passed':True})
 return results

def notify_submit(raw,ram,boot):
 results=[]
 for accepted in [0,1]:
  cpu=stock.setup(raw,ram,boot);cpu.mem_write(0x209bde,b'\x03');cpu.mem_write(0x209be7,b'\x37');cpu.mem_write(0x202000,bytes(range(16)));before=bytes(cpu.mem_read(0x201ffc,24));seen=[];red=seed(cpu)
  def hook(c,a,size,user):
   if a==0x1000:c.emu_stop()
   elif a==0x83c0d2:
    conn,service,attr,pointer=[c.reg_read(r) for r in REGS];length,kind=struct.unpack('<II',bytes(c.mem_read(c.reg_read(UC_ARM_REG_SP),8)))
    assert [conn,service,attr,pointer,length,kind]==[3,0x37,4,0x202000,16,1]
    seen.append([conn,service,attr,pointer,length,kind]);returned(c,accepted)
   elif a<0x40000:raise AssertionError('Unexpected ROM '+hex(a))
  cpu.hook_add(UC_HOOK_CODE,hook);stock.call(cpu,0x82defc,0x202000,16)
  assert cpu.reg_read(UC_ARM_REG_R0)==accepted and len(seen)==1
  assert bytes(cpu.mem_read(0x201ffc,24))==before;preserved(cpu,red)
  results.append({'server_return':accepted,'submission_arguments':seen[0],'input_preserved':True,'passed':True})
 return results

def display_fifo(raw,ram,boot):
 results=[]
 for idle_after_reads in [0,2,None]:
  cpu=stock.setup(raw,ram,boot);cpu.mem_map(0x40012000,0x1000);frame=bytes([3,1,0,6,0x4f,0x4f,7,0x32,3,21,0,0,0,0,0,0]);cpu.mem_write(0x202000,frame)
  before=bytes(cpu.mem_read(0x201ffc,24));writes=[];polls=[];red=seed(cpu)
  def read(c,access,a,size,value,user):
   if a==0x40012014:
    polls.append(True);c.mem_write(a,struct.pack('<I',0x20 if idle_after_reads is not None and len(polls)>idle_after_reads else 0))
  def write(c,access,a,size,value,user):
   if a==0x40012024:writes.append(value)
   else:raise AssertionError('Unexpected peripheral write '+hex(a))
  def hook(c,a,size,user):
   if a==0x1000:c.emu_stop()
   elif a==0x3f918:
    d,n=[c.reg_read(r) for r in REGS[:2]];assert n==20;c.mem_write(d,bytes(n));returned(c)
   elif a==0x3f848:
    d,s,n=[c.reg_read(r) for r in REGS[:3]];assert s==0x202000 and n==16;c.mem_write(d,bytes(c.mem_read(s,n)));returned(c)
   elif a==0x83b6c2:returned(c)
   elif a<0x40000:raise AssertionError('Unexpected ROM '+hex(a))
  cpu.hook_add(UC_HOOK_CODE,hook);cpu.hook_add(UC_HOOK_MEM_READ,read,begin=0x40012000,end=0x40012fff);cpu.hook_add(UC_HOOK_MEM_WRITE,write,begin=0x40012000,end=0x40012fff)
  if idle_after_reads is None:
   cpu.reg_write(UC_ARM_REG_R0,0x202000);cpu.reg_write(UC_ARM_REG_R1,16);cpu.emu_start(0x83af73,0x1000,count=1000)
   assert cpu.reg_read(UC_ARM_REG_PC)!=0x1000 and not writes and len(polls)>1
  else:
   stock.call(cpu,0x83af72,0x202000,16);assert writes==list(b'\x55\xaa'+frame);assert len(polls)==3+idle_after_reads;preserved(cpu,red)
  assert bytes(cpu.mem_read(0x201ffc,24))==before
  results.append({'ready_delayed_reads':idle_after_reads,'poll_count':len(polls),'fifo_bytes':bytes(writes).hex(),'returned':idle_after_reads is not None,'passed':True})
 return results

def frame_interleave(raw,ram,boot):
 results=[]
 for custom in [False,True]:
  cpu=stock.setup(raw,ram,boot);cpu.mem_write(0x20dbb4,bytes([0,1,3,0,0]));before=bytes(cpu.mem_read(0x20dbb0,32));frames=[];red=seed(cpu)
  def hook(c,a,size,user):
   if a==0x1000:c.emu_stop()
   elif a==0x828cce:returned(c,0)
   elif a==0x8358f6:returned(c,1)
   elif a==0x83b3f6:
    pointer,length=[c.reg_read(r) for r in REGS[:2]];assert length==16
    frames.append(bytes(c.mem_read(pointer,16)).hex());returned(c)
   elif a<0x40000:raise AssertionError('Unexpected ROM '+hex(a))
  cpu.hook_add(UC_HOOK_CODE,hook)
  stock.call(cpu,0x83afe6);preserved(cpu,red)
  if custom:
   # Native wrapper executes; emitter capture is the explicit submission substitute.
   cpu.mem_write(0x202000,bytes([3,1,0,6,0x4f,0x4f,7,0x32,3,21,0,0,0,0,0,0]))
   cpu.reg_write(UC_ARM_REG_LR,0x1001);stock.call(cpu,0x83af72,0x202000,16);preserved(cpu,red)
  cpu.reg_write(UC_ARM_REG_LR,0x1001);stock.call(cpu,0x83afe6);preserved(cpu,red)
  after=bytes(cpu.mem_read(0x20dbb0,32))
  assert after[:4]==before[:4] and after[9:]==before[9:]
  results.append({'custom_frame_interleaved_at_submission':custom,'submitted_frames':frames,'stock_page_state_after':after.hex(),'passed':True})
 assert results[0]['submitted_frames']==[results[1]['submitted_frames'][0],results[1]['submitted_frames'][2]]
 assert results[0]['stock_page_state_after']==results[1]['stock_page_state_after']
 return results

def main():
 raw=ORIGINAL.read_bytes();assert hashlib.sha256(raw).hexdigest()==PIN;stock.validate(raw);ram,boot,_=stock.initialize(raw)
 results={'registrations':registrations(raw,ram,boot),'writes':writes(raw,ram,boot),'notify':notify(raw,ram,boot),'notify_submit':notify_submit(raw,ram,boot),'display_fifo':display_fifo(raw,ram,boot),'stock_frame_interleave':frame_interleave(raw,ram,boot)}
 assert ORIGINAL.read_bytes()==raw
 report={'checked_at_utc':datetime.now(timezone.utc).isoformat(),'original_sha256':PIN,'source_sha256':{str(p.relative_to(ROOT)):hashlib.sha256(p.read_bytes()).hexdigest() for p in [Path(__file__),BASE/'prepare.py',BASE/'platform-port/check_stock_ports.py']},'cases':sum(len(v) for v in results.values()),'results':results,'substitutions':['ROM copy/zero/log','server_register success/failure and allocated service ID','server_send_data return0/1 at83c0d2; no controller completion','UART command handler82bd02 and OTA handler82e376','APP IO queue submission826898','LCD brightness timer83b6c2','Peripheral status flag and captured FIFO writes; no physical display','Stock formatter readiness/page query828cce=0 and8358f6=1; custom interleave modeled at submission boundary'], 'actual_native_executed':['UART/OTA registration wrappers','UART/OTA write callbacks','UART16-byte copied ring enqueue','LCD frame wrapper/emitter, actual flag test83a37a and synchronous FIFO loop83b39c'],'input_redzones_and_callee_saved_verified':True,'visible_display_acknowledgment_proven':False,'updater_recovery_proven':False,'hardware_tested':False,'firmware_image_created':False,'flash_ready':False}
 (HERE/'native-transport-checks.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps({'cases':report['cases'],'passed':True,'flash_ready':False},indent=2))
if __name__=='__main__':main()
