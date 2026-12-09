#!/usr/bin/env python3
"""Actual-source gate/native69 comparison; sensor/driver boundaries modeled, no device IO."""
from pathlib import Path
import hashlib,importlib.util,io,json,shutil,struct,subprocess,sys,tempfile
from elftools.elf.elffile import ELFFile
from unicorn import Uc,UC_ARCH_ARM,UC_MODE_THUMB,UC_MODE_MCLASS,UC_HOOK_CODE
from unicorn.arm_const import *
HERE=Path(__file__).resolve().parent;BASE=HERE.parents[1];ROOT=BASE.parents[1]
SOURCE=HERE/'stock17_heart_gate.c';SELECT='PWNRING_SELECT_STOCK17_HEART_REQUEST_ABI';REMOVE='PWNRING_NO_HEART_MEASUREMENT'
CALL='((unsigned (*)(void))(uintptr_t)0x828ccfu)()'
sys.dont_write_bytecode=True
spec=importlib.util.spec_from_file_location('heart_gate_menu_identity',BASE/'pulse-removal-review/menu-check.py')
menu=importlib.util.module_from_spec(spec);spec.loader.exec_module(menu)
LLD=ROOT/'analysis/hid-project/tools/lld/usr/lib/llvm-21/bin/ld.lld'
REGS=[UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_R2,UC_ARM_REG_R3]
SAVED=[UC_ARM_REG_R4,UC_ARM_REG_R5,UC_ARM_REG_R6,UC_ARM_REG_R7,UC_ARM_REG_R8,UC_ARM_REG_R9,UC_ARM_REG_R10,UC_ARM_REG_R11]
EXTERNAL={0x136bc,0x13694,0x8358c0,0x833dca,0x833db0,0x82a16c,0x82df68,0x83afc4,0x834e6e,0x834d66,0x834b5c,0x834ce8,0x834ea2,0x82e460}
def run(args):
 p=subprocess.run(list(map(str,args)),capture_output=True,text=True,timeout=60)
 if p.returncode:raise RuntimeError(p.stdout+p.stderr)
 return p.stdout.strip()
def check_host(run_command,compiler,temp):
 original=SOURCE.read_text();assert original.count(CALL)==1
 fixture=Path(temp)/'heart-gate-host.c';output=Path(temp)/'heart-gate-host'
 fixture.write_text('unsigned modeled_charging(void);\n'+original.replace(CALL,'modeled_charging()')+r'''
#include <assert.h>
#include <limits.h>
#include <stdio.h>
static unsigned queries,status;
unsigned modeled_charging(void){queries++;return status;}
int main(void){
 unsigned checks=0;uint8_t p[16]={0x69};const unsigned values[]={0,1,2,UINT_MAX};
 queries=0;assert(pwn_stock17_heart_request_gate(0)==1&&!queries);checks++;
 for(unsigned n=0;n<sizeof(values)/sizeof(*values);n++)for(unsigned kind=0;kind<256;kind++){
  status=values[n];queries=0;p[1]=(uint8_t)kind;unsigned blocked=kind==1||kind==6;
  assert(pwn_stock17_heart_request_gate(p)==(blocked?1:status));assert(queries==!blocked);checks++;
 }
 assert(checks==1025);puts("Heart request gate host PASS:1025 modeled-charging checks");return 0;
}
''')
 run_command([compiler,'-std=c11','-O1','-g','-Wall','-Wextra','-Werror','-fsanitize=address,undefined','-fno-omit-frame-pointer','-D'+SELECT,'-D'+REMOVE,fixture,'-o',output])
 result=run_command([output]);assert 'PASS:1025' in result and SOURCE.read_text()==original;return result

def native(raw,code,symbol,kind,charging,patched,sub=None):
 cpu=Uc(UC_ARCH_ARM,UC_MODE_THUMB|UC_MODE_MCLASS)
 cpu.mem_map(0,0x40000);cpu.mem_map(0x820000,0x30000);cpu.mem_write(0x825fb0,raw)
 cpu.mem_map(0x200000,0x20000);cpu.mem_map(0x850000,0x30000)
 for a,b in code:cpu.mem_write(a,b)
 gate=struct.unpack_from('<I',raw,0x82b5f0-0x825fb0)[0]
 cpu.mem_write(gate+2,struct.pack('<H',1));cpu.mem_write(gate+0x10,struct.pack('<I',1))
 frame=bytearray(16);frame[:3]=bytes([0x69,kind,(0 if kind<3 else 0x25) if sub is None else sub]);frame[15]=sum(frame[:15])&255
 cpu.mem_write(0x202000,bytes(frame));calls=[];packets=[];queries=0;gate_hits=0
 if patched:cpu.mem_write(0x82b400,menu.bl(0x82b400,symbol))
 def returned(value=0):cpu.reg_write(UC_ARM_REG_R0,value);cpu.reg_write(UC_ARM_REG_PC,cpu.reg_read(UC_ARM_REG_LR))
 def hook(c,address,size,ignored):
  nonlocal queries,gate_hits
  args=[c.reg_read(r) for r in REGS]
  if address==0x1000:c.emu_stop();return
  if patched and address==(symbol&~1):assert args[0]==0x202000;gate_hits+=1
  if address==0x828cce:queries+=1;returned(charging);return
  if address in EXTERNAL:
   result=1
   if address==0x82a16c:assert args[1]==15;result=sum(c.mem_read(args[0],15))&255
   elif address==0x82df68:packets.append(bytes(c.mem_read(args[0],16)))
   elif address==0x13694:calls.append([hex(address),*args[:2]])
   elif address in (0x136bc,0x8358c0,0x833dca,0x833db0):calls.append([hex(address),args[0]])
   else:calls.append([hex(address)])
   returned(result);return
  assert 0x82b3f0<=address<0x82b5b4 or any(a<=address<a+len(b) for a,b in code),hex(address)
 cpu.hook_add(UC_HOOK_CODE,hook)
 cpu.reg_write(UC_ARM_REG_R0,0x202000);cpu.reg_write(UC_ARM_REG_LR,0x1001);cpu.reg_write(UC_ARM_REG_SP,0x203000)
 before=[0xa5000000+i for i in range(8)]
 for r,v in zip(SAVED,before):cpu.reg_write(r,v)
 cpu.mem_write(0x202d00,b'\x5a'*32);cpu.emu_start(0x82b3f1,0x1000,count=5000)
 assert cpu.reg_read(UC_ARM_REG_PC)==0x1000 and cpu.reg_read(UC_ARM_REG_SP)==0x203000
 assert [cpu.reg_read(r) for r in SAVED]==before and bytes(cpu.mem_read(0x202d00,32))==b'\x5a'*32
 assert bytes(cpu.mem_read(0x202000,16))==frame and gate_hits==int(patched)
 assert len(packets)==1 and packets[0][:2]==bytes([0x69,kind]) and packets[0][15]==sum(packets[0][:15])&255
 return {'calls':calls,'packets':[p.hex() for p in packets],'queries':queries,'globals_sha256':hashlib.sha256(bytes(cpu.mem_read(0x207c00,0x7000))).hexdigest()}

def check_request_gate(run_command,linker,objects,temp):
 identity=menu.identity();raw=menu.stock.ORIGINAL.read_bytes();menu.qualify(raw)
 assert raw[0x82b3f6-0x825fb0:0x82b3f8-0x825fb0]==bytes.fromhex('0446')
 assert raw[0x82b400-0x825fb0:0x82b404-0x825fb0]==bytes.fromhex('fdf765fc')
 script=Path(temp)/'heart-request-fixture.ld';image=Path(temp)/'heart-request-fixture.elf'
 script.write_text('ENTRY(pwn_stock17_heart_request_gate)\nSECTIONS { .text 0x850000 : { *(.text*) } .rodata : { *(.rodata*) } /DISCARD/ : { *(.ARM.exidx*) *(.ARM.extab*) } }\n')
 run_command([linker,'--gc-sections','--undefined=pwn_stock17_heart_request_gate','-T',script,*objects,'-o',image])
 elf=ELFFile(io.BytesIO(image.read_bytes()));symbols=list(elf.get_section_by_name('.symtab').iter_symbols())
 symbol=next(int(s['st_value']) for s in symbols if s.name=='pwn_stock17_heart_request_gate');assert symbol&1
 code=[(int(s['sh_addr']),s.data()) for s in elf.iter_sections() if s['sh_flags']&2 and s['sh_type']!='SHT_NOBITS' and s['sh_size']]
 cases=unchanged=refused=0
 for charging in (0,1):
  for kind in range(256):
   actual=native(raw,code,symbol,kind,charging,True)
   baseline=native(raw,code,symbol,kind,1 if kind in (1,6) else charging,False)
   if kind in (1,6):
    assert actual['calls']==[] and actual['queries']==0 and actual['globals_sha256']==baseline['globals_sha256'] and actual['packets']==baseline['packets'];refused+=1
   else:assert actual==baseline;unchanged+=1
   cases+=1
 for action in range(5):
  actual=native(raw,code,symbol,6,0,True,action);reference=native(raw,code,symbol,6,1,False,action)
  assert actual['calls']==[] and actual['queries']==0 and actual['packets']==reference['packets'] and actual['globals_sha256']==reference['globals_sha256'];cases+=1;refused+=1
 assert hashlib.sha256(menu.stock.ORIGINAL.read_bytes()).hexdigest()==menu.PIN
 return {'actual_native_handler_cases':cases,'nonheart_original_behavior_cases':unchanged,'heart_honest_refusal_cases':refused,
  'type1_refusal_ack':'6901010000000000000000000000006b','type6_refusal_ack':'69060200000000000000000000000071',
  'source_pointer_at_gate_checked':True,'input_saved_registers_sp_redzones_preserved':True,'no_heart_timer_or_driver_submission':True,
  'heart_identity_proof':identity,'substitutions':['original charging query returns chosen0/1','timer stop/restart,marker,display/mode helpers record only','sensor request API records masks','checksum/UART receiver'],
  'shared_mask_api_changed':False,'hardware_tested':False,'flash_ready':False}

def main():
 compiler=shutil.which('clang');assert compiler and LLD.is_file()
 flags=[compiler,'--target=arm-none-eabi','-mcpu=cortex-m0plus','-mthumb','-mfloat-abi=soft','-std=c11','-Oz','-ffreestanding','-fno-builtin','-fno-stack-protector','-fno-unwind-tables','-fno-asynchronous-unwind-tables','-ffunction-sections','-fdata-sections','-Wall','-Wextra','-Werror']
 with tempfile.TemporaryDirectory(prefix='r11c-heart-request-',dir='/tmp') as d:
  obj=Path(d)/'heart-request.o';rejected=0
  for selected in ([],['-D'+SELECT],['-D'+REMOVE]):
   p=subprocess.run([*flags,*selected,'-c',str(SOURCE),'-o',str(obj)],capture_output=True,text=True,timeout=30);assert p.returncode;rejected+=1
  run([*flags,'-D'+SELECT,'-D'+REMOVE,'-c',SOURCE,'-o',obj])
  elf=ELFFile(io.BytesIO(obj.read_bytes()));symbols=list(elf.get_section_by_name('.symtab').iter_symbols())
  assert not [s.name for s in symbols if s.name and s['st_shndx']=='SHN_UNDEF']
  assert not any(s['sh_flags']&3==3 and s['sh_size'] for s in elf.iter_sections())
  attributes=run(['readelf','-A',obj]);assert 'Tag_CPU_arch: v6S-M' in attributes and 'Tag_THUMB_ISA_use: Thumb-1' in attributes
  code=sum(s['sh_size'] for s in elf.iter_sections() if s['sh_flags']&4);unwind=sum(s['sh_size'] for s in elf.iter_sections() if s.name.startswith('.ARM.exidx'))
  result=check_request_gate(run,LLD,[obj],Path(d));host_result=check_host(run,compiler,Path(d))
 report={'original_sha256':menu.PIN,'source_sha256':{p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in (SOURCE,Path(__file__))},'compile_guards':[SELECT,REMOVE],
  'unselected_compile_rejections':rejected,'code_bytes':code,'cantunwind_bytes':unwind,'writable_allocated_bytes':0,'undefined_symbols':[],
  'host_sanitizers':host_result,'native':result,'required_patch':{'address':'0x82b400','expected':'fdf765fc','original_target':'0x828cce','replacement':'pwn_stock17_heart_request_gate'},
  'production_adopted':False,'firmware_image_created':False,'reclaimed_pulse_bytes':0,'flash_ready':False}
 (HERE/'heart-gate-checks.json').write_text(json.dumps(report,indent=2)+'\n')
 print(json.dumps({'native_cases':result['actual_native_handler_cases'],'unchanged_nonheart':result['nonheart_original_behavior_cases'],'honest_refusals':result['heart_honest_refusal_cases'],'host_checks':1025,'code_bytes':code,'compile_rejections':rejected,'flash_ready':False}))
if __name__=='__main__':main()
