#!/usr/bin/env python3
"""Current-stock step source/menu identity only; no sensor or image operation."""
from pathlib import Path
import hashlib,json,struct
from unicorn import Uc,UC_ARCH_ARM,UC_MODE_THUMB,UC_MODE_MCLASS,UC_HOOK_CODE
from unicorn.arm_const import *
HERE=Path(__file__).resolve().parent;ROOT=HERE.parents[2];BIAS=0x825fb0
PIN='2d0f480efde36a17bdd1896020fff2a4f2b3105da72077b1d0b9664a29aaf1c2'
SAVED=[UC_ARM_REG_R4,UC_ARM_REG_R5,UC_ARM_REG_R6,UC_ARM_REG_R7,UC_ARM_REG_R8,UC_ARM_REG_R9,UC_ARM_REG_R10,UC_ARM_REG_R11]
def main():
 raw=(ROOT/'firmware/original/R11C_1304/RT11C_1.00.17_251215.bin').read_bytes();assert hashlib.sha256(raw).hexdigest()==PIN
 phone_path=HERE/'phone-framing-checks.json';phone=json.loads(phone_path.read_text())
 assert phone['both_parsers_strip_command_and_checksum'] and phone['command72_selects_named_today_step_decoder'] and phone['first_three_payload_bytes_named_total_steps'] and phone['actual_apk_byte_order_vectors']==5
 assert hashlib.sha256((HERE/'check_phone_framing.py').read_bytes()).hexdigest()==phone['checker_sha256']
 assert hashlib.sha256((HERE/'phone-framing-evidence.json').read_bytes()).hexdigest()==phone['evidence_sha256']
 # Already mapped today-step serializer: getter return -> R7 -> frame[1..3], big-endian24.
 assert raw[0x82af9a-BIAS:0x82afa0-BIAS].hex()=='06f054fd0746'
 assert raw[0x82afae-BIAS:0x82afbc-BIAS].hex()=='482202703a0c42703a0a8270c770'
 word=lambda a:struct.unpack_from('<I',raw,a-BIAS)[0]
 assert word(0x831be8)==0x20bb04 and raw[0x831a46-BIAS:0x831a4e-BIAS].hex()=='68480c3040687047'
 assert word(0x838960)==0x20dbc0 and word(0x838b3c)==0x20d82e and word(0x838b40)==0x208a08
 cpu=Uc(UC_ARCH_ARM,UC_MODE_THUMB|UC_MODE_MCLASS)
 cpu.mem_map(0x820000,0x30000);cpu.mem_write(BIAS,raw);cpu.mem_map(0x200000,0x10000);cpu.mem_map(0x1000,0x40000)
 records=[];calls=[];frames=[];publications=[];render_values=[];getter_calls=[];trail=[]
 def ret(value=0):cpu.reg_write(UC_ARM_REG_R0,value);cpu.reg_write(UC_ARM_REG_PC,cpu.reg_read(UC_ARM_REG_LR))
 def hook(c,a,n,_):
  trail.append(a)
  if a==0x1000:c.emu_stop();return
  r=[c.reg_read(q) for q in (UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_R2)]
  if a==0x3f848:c.mem_write(r[0],bytes(c.mem_read(r[1],r[2])));ret(r[0]);return
  if a==0x3f914:c.mem_write(r[0],bytes(r[1]));ret(r[0]);return
  if a in (0x828cce,0x8358b4):ret(0);return
  if a==0x8279f2:ret(123456);return
  if a==0x827128:publications.append(r[:2]);ret(1);return
  if a==0x8387d8:calls.append(r[:2]);return
  if a==0x831a46:getter_calls.append(a);return
  if a==0x83af6c:ret(0);return
  if a==0x83af3a:render_values.append(r[1]);ret(0);return
  if a==0x83af72:frames.append(bytes(c.mem_read(r[0],r[1])));ret(0);return
  allowed=((0x831a46,0x831a4e),(0x8387d8,0x838a26),(0x838a58,0x838ac8),(0x838aca,0x838b0a),(0x83b1a8,0x83b268),(0x83e8fc,0x83e916))
  assert any(x<=a<z for x,z in allowed),'Unexpected code '+hex(a)
 def invoke(entry,*args):
  for r,v in zip((UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_R2,UC_ARM_REG_R3),args):cpu.reg_write(r,v)
  before=[0xa5000000+i for i in range(8)]
  for r,v in zip(SAVED,before):cpu.reg_write(r,v)
  cpu.reg_write(UC_ARM_REG_SP,0x203000);cpu.reg_write(UC_ARM_REG_LR,0x1001)
  cpu.mem_write(0x202f80,b'\x5a'*32);cpu.mem_write(0x203000,b'\xa6'*32)
  try:cpu.emu_start(entry|1,0,count=1000)
  except Exception as error:raise AssertionError('Native fixture stopped at '+hex(cpu.reg_read(UC_ARM_REG_PC))+'; trail='+str([hex(a) for a in trail[-16:]])) from error
  assert cpu.reg_read(UC_ARM_REG_PC)==0x1000 and cpu.reg_read(UC_ARM_REG_SP)==0x203000
  assert [cpu.reg_read(r) for r in SAVED]==before
  assert bytes(cpu.mem_read(0x202f80,32))==b'\x5a'*32 and bytes(cpu.mem_read(0x203000,32))==b'\xa6'*32
  return cpu.reg_read(UC_ARM_REG_R0)
 cpu.hook_add(UC_HOOK_CODE,hook)
 for value in (0,1,0x1234,0x123456,0xffffffff):
  cpu.mem_write(0x20bb14,struct.pack('<I',value));assert invoke(0x831a46)==value
  cpu.mem_write(0x20dbb4,bytes(48));cpu.mem_write(0x20dbc1,b'\x01');cpu.mem_write(0x20dbb9,b'\x01')
  cpu.mem_write(0x20d82e,bytes(12));cpu.mem_write(0x208a08,b'\x03')
  before_getters=len(getter_calls);before_calls=len(calls);before_frames=len(frames)
  invoke(0x83b1a8,0x11) # actual stock tap increments current1 to2 and publishes cause0f/page2
  assert bytes(cpu.mem_read(0x20dbc1,1))==b'\x02'
  queued=bytes(cpu.mem_read(0x20d82e,12));assert queued[:6]==bytes.fromhex('0f0002000000')
  invoke(0x838a58)
  assert calls[before_calls:]==[[2,0]] and getter_calls[before_getters:]==[0x831a46]
  assert len(frames)==before_frames+1 and render_values[-1]==value&0xffff
  assert bytes(cpu.mem_read(0x20d82e,12))==bytes(12)
  records.append(dict(value=hex(value),actual_menu_page=2,queued_cause='0x0f',renderer='0x8387d8',actual_step_getter='0x831a46',rendered_integer=value&0xffff,sp_saved_registers_redzones_preserved=True))
 # Negative control: the adjacent ignored cause0e must not invoke renderer/getter.
 before=len(calls);cpu.mem_write(0x20d82e,bytes.fromhex('0e0002000000')+bytes(6));invoke(0x838a58);assert len(calls)==before
 result=dict(stock_sha256=PIN,checker_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),phone_framing_receipt_sha256=hashlib.sha256(phone_path.read_bytes()).hexdigest(),cases=records,negative_control_cause='0x0e',native_executions=len(records)*3+1,step_page_identity_qualified=True,step_page=2,step_counter_word='0x20bb14',menu_page2_calls_same_getter_as_today_step_reply=True,old_cause0f_ignored_statement_corrected=True,substitutions=['all RAM/input synthetic','ROM byte copy/zero semantics; no ROM bytes loaded or executed','charging/mode return0,uptime123456','event publication records request only','LCD format/send boundaries record integer/frame without hardware'],qualified_reclaim_bytes=0,hardware_tested=False,firmware_modified=False,flash_ready=False)
 (HERE/'identity-native-checks.json').write_text(json.dumps(result,indent=2)+'\n')
 print('PASS:16 native getter/menu/consumer executions; page2->831a46; cause0f renderer/cause0e ignored; no reclaim approval')
if __name__=='__main__':main()
