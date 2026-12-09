#!/usr/bin/env python3
"""Bounded current-stock step request routes; no image changes or sensor execution."""
from pathlib import Path
import hashlib,json
from unicorn import Uc,UC_ARCH_ARM,UC_MODE_THUMB,UC_MODE_MCLASS,UC_HOOK_CODE
from unicorn.arm_const import UC_ARM_REG_R0,UC_ARM_REG_R4,UC_ARM_REG_R5,UC_ARM_REG_SP,UC_ARM_REG_LR,UC_ARM_REG_PC
HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
PIN='2d0f480efde36a17bdd1896020fff2a4f2b3105da72077b1d0b9664a29aaf1c2'
APK_PIN='7199703c7c857b849675272fb8dca7ecfbe0b5b19d7f4650f64536d69ac902a1'
BIAS=0x825fb0
def main():
 raw=(ROOT/'firmware/original/R11C_1304/RT11C_1.00.17_251215.bin').read_bytes()
 assert hashlib.sha256(raw).hexdigest()==PIN
 assert hashlib.sha256((ROOT/'QRing_1.0.0.35_APKPure.apk').read_bytes()).hexdigest()==APK_PIN
 evidence=json.loads((HERE/'phone-evidence.json').read_text())
 fields={v['name']:v['dex_static_value']['value'] for r in evidence['records'] for v in r.get('fields',[])}
 assert fields['CMD_GET_STEP_TOTAL_SOMEDAY']==7 and fields['CMD_GET_STEP_SOMEDAY_DETAIL']==0x43 and fields['CMD_GET_STEP_TODAY']==0x48
 assert raw[0x82af8c-BIAS:0x82af90-BIAS]==bytes.fromhex('f0b585b0')
 assert raw[0x82b002-BIAS:0x82b004-BIAS]==bytes.fromhex('69e4') # branch to shared epilogue82a8d8
 cases=[]
 for command,target in ((7,0x82acd8),(0x43,0x82aeb6),(0x48,0x82af8c)):
  cpu=Uc(UC_ARCH_ARM,UC_MODE_THUMB|UC_MODE_MCLASS)
  cpu.mem_map(0x820000,0x30000);cpu.mem_write(BIAS,raw)
  cpu.mem_map(0x200000,0x10000)
  frame=bytes([command])+bytes(15);cpu.mem_write(0x202000,frame)
  cpu.reg_write(UC_ARM_REG_R0,0x202000);cpu.reg_write(UC_ARM_REG_R4,0x12345678);cpu.reg_write(UC_ARM_REG_R5,0x87654321)
  cpu.reg_write(UC_ARM_REG_SP,0x203000);cpu.reg_write(UC_ARM_REG_LR,0x1001)
  reached=[];substituted=[]
  def hook(c,a,n,_):
   if a==0x82e24a:
    substituted.append(a);c.reg_write(UC_ARM_REG_R0,0);c.reg_write(UC_ARM_REG_PC,c.reg_read(UC_ARM_REG_LR));return
   if 0x82b972<=a<0x82bd02 or 0x83e8fc<=a<0x83e916:return
   assert a==target,hex(a);reached.append(a);c.emu_stop()
  cpu.hook_add(UC_HOOK_CODE,hook);cpu.emu_start(0x82b973,0,count=300)
  assert reached==[target] and bytes(cpu.mem_read(0x202000,16))==frame
  assert substituted==([0x82e24a] if command==7 else [])
  cases.append(dict(command=hex(command),target=hex(target),actual_dispatch_and_switch=True,target_body_executed=False))
 report=dict(stock_sha256=PIN,apk_sha256=APK_PIN,cases=cases,checker_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),phone_evidence_sha256=hashlib.sha256((HERE/'phone-evidence.json').read_bytes()).hexdigest(),substitutions=['ordinary pre-dispatch helper82e24a returns0; called bodies stopped before execution; RAM/input synthetic'],step_menu_page_qualified=False,step_getter_831a46_identity_qualified=False,qualified_reclaim_bytes=0,firmware_modified=False,device_calls=False,flash_ready=False)
 (HERE/'mapping-checks.json').write_text(json.dumps(report,indent=2)+'\n')
 print('PASS:3 actual current-stock request routes;0 qualified step-reclaim bytes')
if __name__=='__main__':main()
