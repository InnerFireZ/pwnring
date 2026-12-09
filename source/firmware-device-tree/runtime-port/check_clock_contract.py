#!/usr/bin/env python3
"""Bounded CLOCK-only rejection proof using saved source/SDK; no provider or device IO."""
import hashlib,json,struct,sys
from pathlib import Path
from unicorn import UC_HOOK_CODE
from unicorn.arm_const import UC_ARM_REG_R0,UC_ARM_REG_SP,UC_ARM_REG_LR,UC_ARM_REG_PC,UC_ARM_REG_R4,UC_ARM_REG_R5,UC_ARM_REG_R6,UC_ARM_REG_R7,UC_ARM_REG_R8,UC_ARM_REG_R9,UC_ARM_REG_R10,UC_ARM_REG_R11
HERE=Path(__file__).resolve().parent;ROOT=HERE.parents[2]
PIN='2d0f480efde36a17bdd1896020fff2a4f2b3105da72077b1d0b9664a29aaf1c2'
OBJECT_PIN='e72c424576a4b4de2f0199e140cfe3eb4757d2a7f2ff7d538bde2caaa7ea3293'
SDK=Path('/tmp/orbit-r11c-sdk-reference/vendor/realtek/BEE3_SDK_V1.4.1/sdk')
SAVED=[UC_ARM_REG_R4,UC_ARM_REG_R5,UC_ARM_REG_R6,UC_ARM_REG_R7,UC_ARM_REG_R8,UC_ARM_REG_R9,UC_ARM_REG_R10,UC_ARM_REG_R11]
def sha(path):return hashlib.sha256(path.read_bytes()).hexdigest()
def main():
 sys.path.insert(0,str(HERE.parent/'platform-port'));import check_stock_ports as stock
 raw=stock.ORIGINAL.read_bytes();assert sha(stock.ORIGINAL)==PIN;stock.validate(raw);ram,boot,_=stock.initialize(raw)
 obj=HERE/'build/r11c-runtime-production-prep-m0.o';assert sha(obj)==OBJECT_PIN
 sdk_paths=[SDK/'inc/os/os_sched.h',SDK/'inc/peripheral/rtl876x_rtc.h',SDK/'inc/platform/rtl876x.h',SDK/'src/mcu/peripheral/rtl876x_rtc.c']
 sched=sdk_paths[0].read_text();rtc=sdk_paths[1].read_text();regs=sdk_paths[2].read_text();rtc_source=sdk_paths[3].read_text()
 assert 'uint64_t os_sys_time_get(void);' in sched and 'uint64_t os_sys_tick_get(void);' in sched
 assert 'Reset 24bit-RTC Counter' in rtc and 'Start or stop RTC 24bit-RTC Counter' in rtc
 assert '__I  uint32_t CNT;' in regs and 'void RTC_ResetCounter(void)' in rtc_source
 assert struct.unpack_from('<4I',raw,0x827a8c-0x825fb0)==(0x40000100,0x2089a4,0x2001e0,0x209a68)
 cases=[]
 for source,frequency in [(0,32768),(1,32000)]:
  cpu=stock.setup(raw,ram,boot);cpu.mem_map(0x40000000,0x1000)
  cpu.mem_write(0x2001ec,bytes([source]));cpu.mem_write(0x2089a8,struct.pack('<II',100,1));cpu.mem_write(0x209a68,bytes(4));cpu.mem_write(0x40000130,struct.pack('<I',frequency+1));rebases=[]
  def hook(c,address,size,user):
   if address==0x8278ac:
    # Native rebase body is a boundary, not a claim that RTC/reset behavior is known.
    rebases.append(struct.unpack('<I',bytes(c.mem_read(0x2089a8,4)))[0]);c.reg_write(UC_ARM_REG_PC,c.reg_read(UC_ARM_REG_LR))
   elif address<0x40000 and address!=0x1000:raise AssertionError(hex(address))
  cpu.hook_add(UC_HOOK_CODE,hook)
  def call(entry,*args):
   for i,r in enumerate(SAVED):cpu.reg_write(r,0xa5000000+i)
   cpu.reg_write(UC_ARM_REG_SP,0x203000);cpu.reg_write(UC_ARM_REG_LR,0x1001);cpu.mem_write(0x202d00,b'\x5a'*32);stock.call(cpu,entry,*args)
   assert cpu.reg_read(UC_ARM_REG_SP)==0x203000 and [cpu.reg_read(r) for r in SAVED]==[0xa5000000+i for i in range(8)]
   assert bytes(cpu.mem_read(0x202d00,32))==b'\x5a'*32
   return cpu.reg_read(UC_ARM_REG_R0)
  before=call(0x8279f2);assert before==101
  call(0x8279e4,50);after=call(0x8279f2);assert after==51 and rebases==[50] and after<before
  assert struct.unpack('<I',bytes(cpu.mem_read(0x40000130,4)))[0]==frequency+1
  cases.append({'source_flag':source,'frequency':frequency,'native_seconds_before':before,'native_seconds_after_wall_set':after,'wall_setter_wrote_base_before_rebase':True,'rebase_body_modeled':True,'raw_counter_unchanged_in_fixture':True,'passed':True})
  cpu.mem_write(0x2089a8,bytes(4));cpu.mem_write(0x40000130,struct.pack('<I',1+frequency//2));assert call(0x8279f2)==0
  cases.append({'source_flag':source,'case':'native_getter_discards_half_second','passed':True})
  cpu.mem_write(0x209a68,struct.pack('<I',900));assert call(0x8279f2)==900
  cases.append({'source_flag':source,'case':'independent_seconds_offset_changes_output','passed':True})
 width_cases=[]
 for frequency in (32000,32768):
  previous,current=0xfffff0,0x10;delta32=(current-previous)&0xffffffff;delta24=(current-previous)&0xffffff
  assert delta24==32 and delta32>0xff000000
  width_cases.append({'frequency':frequency,'hypothetical_24bit_wrap':[previous,current],'runtime_uint32_delta':delta32,'24bit_delta':delta24,'uint32_elapsed_millis':delta32*1000//frequency,'24bit_elapsed_millis':delta24*1000//frequency,'actual_ring_counter_width_claimed':False})
 assert sha(obj)==OBJECT_PIN and sha(stock.ORIGINAL)==PIN
 result={'stock_sha256':PIN,'production_object_sha256_before_after':OBJECT_PIN,'script_sha256':sha(Path(__file__)),'source_functions_sha256':{hex(start):hashlib.sha256(raw[start-0x825fb0:end-0x825fb0]).hexdigest() for start,end in [(0x8278ac,0x8278fc),(0x8279e4,0x8279f2),(0x8279f2,0x827a30)]},'sdk_sha256':{str(p):sha(p) for p in sdk_paths},'native_wall_clock_cases':cases,'counter_domain_examples':width_cases,'prior_negative_leads_reused':{'13163/13181':'No exact current-unit symbol/entry/return-unit qualification; not rescanned or called','raw40000130':'Hardware counter width, prescaler, stop/reset lifetime and source transitions unproved'},'missing_minimum_contract':['An exact current-unit monotonic API entry with return width/units and scheduler/low-power lifetime, OR exact RTC width/prescaler/reset/source-transition contract','A common monotonic domain for elapsed deadlines and genuine physical press-start timestamps'],'selected_provider':None,'runtime_ticks_still_unresolved':True,'production_source_or_object_changed':False,'blocked_lifecycle_auth_or_ROM_task_resumed':False,'new_live_calls':False,'hardware_tested':False,'flash_ready':False}
 (HERE/'clock-contract-gap.json').write_text(json.dumps(result,indent=2)+'\n');print(json.dumps({'native_clock_cases':len(cases),'counter_domain_examples':len(width_cases),'provider_qualified':False,'production_unchanged':True,'flash_ready':False}))
if __name__=='__main__':main()
