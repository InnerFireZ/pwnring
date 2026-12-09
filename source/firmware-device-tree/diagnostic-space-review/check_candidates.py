#!/usr/bin/env python3
"""Bounded ordinary diagnostic-call inventory; no logger/body/device execution."""
from pathlib import Path
import hashlib,json,re
from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
HERE=Path(__file__).resolve().parent;ROOT=HERE.parents[2];BIAS=0x825fb0
PIN='2d0f480efde36a17bdd1896020fff2a4f2b3105da72077b1d0b9664a29aaf1c2'
SDK=Path('/tmp/orbit-r11c-sdk-reference/vendor/realtek/BEE3_SDK_V1.4.1/sdk/inc/platform/trace.h')
def main():
 raw=(ROOT/'firmware/original/R11C_1304/RT11C_1.00.17_251215.bin').read_bytes();assert hashlib.sha256(raw).hexdigest()==PIN
 header=SDK.read_text();assert 'void log_buffer(uint32_t info, uint32_t log_str_index, uint8_t param_num, ...);' in header
 md=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
 areas=[(0x826700,0x826a00),(0x830000,0x833740),(0x838000,0x838b60),(0x83ad00,0x83b700)]
 matches=[]
 for lo,hi in areas:
  for a in range(lo,hi,2):
   i=next(md.disasm(raw[a-BIAS:a-BIAS+4],a),None)
   if i and i.mnemonic=='bl' and i.op_str=='#0x5aa8':matches.append(a)
 assert matches==[0x8268e4,0x8332ce,0x83ad26,0x83ad3e,0x83ad6a,0x83ad8a,0x83adea]
 # The task explicitly preserves fault/error handling and non-log service paths.
 # This inventory grants no removal and makes no side-effect claim about ROM.
 candidates=[dict(entry='0x826898',log_sites=['0x8268e4'],classification='APP IO/event queue failure reporting; preserve error/fault contract',qualified_bytes=0),dict(entry='0x8332aa',log_sites=['0x8332ce'],classification='nonzero sensor/status error report plus separate diagnostic helper; callback return contract not qualified for deletion',qualified_bytes=0),dict(entry='0x83ad1c',log_sites=['0x83ad26','0x83ad3e'],classification='indexed callback/record management, not established ordinary UI diagnostic-only function; excluded',qualified_bytes=0),dict(entry='0x83ad52',log_sites=['0x83ad6a','0x83ad8a','0x83adea'],classification='callback registration/allocation and error branches, not established ordinary UI diagnostic-only function; excluded',qualified_bytes=0)]
 assert raw[0x8268e8-BIAS:0x8268ec-BIAS].hex()=='00207cbd'
 result=dict(stock_sha256=PIN,checker_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),public_trace_header=str(SDK),public_trace_header_sha256=hashlib.sha256(SDK.read_bytes()).hexdigest(),public_logger_contract='void log_buffer(info,log_str_index,param_num,...); used by DBG_BUFFER',symbol_mapping='5aa9=log_buffer supplied and independently verified by root; no ROM implementation inspected',scanned_address_ranges=[[hex(a),hex(z)] for a,z in areas],observed_logger_bl_sites=[hex(a) for a in matches],reviewed_functions=candidates,qualified_reclaim_bytes=0,qualified_string_or_literal_bytes=0,overwrites_proposed=[],limits=['Only these bounded already-reviewed areas/functions were assessed; not an all-firmware logging audit','No logger-side effects, latency, synchronization or hardware behavior inferred from its void prototype','Trace indexes are not claimed as embedded ASCII strings or free space; queue-source/timer names and shared literals remain intact'],canonical_changes=False,firmware_image_created=False,device_calls=False,flash_ready=False)
 (HERE/'candidate-checks.json').write_text(json.dumps(result,indent=2)+'\n')
 print('PASS:7 observed logger calls,4 candidate callers;0 qualified code/data bytes; no execution or deletion')
if __name__=='__main__':main()
