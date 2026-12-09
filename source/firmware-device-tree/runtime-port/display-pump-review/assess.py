#!/usr/bin/env python3
"""Five-function static display-pump feasibility; no execution, image or driver."""
from pathlib import Path
import hashlib,json,re,struct
from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB,CS_MODE_MCLASS
HERE=Path(__file__).resolve().parent;BASE=HERE.parents[1];ROOT=BASE.parents[1]
SOURCE=ROOT/'firmware/original/R11C_1304/RT11C_1.00.17_251215.bin'
PIN='2d0f480efde36a17bdd1896020fff2a4f2b3105da72077b1d0b9664a29aaf1c2';BIAS=0x825fb0
SPANS=[(0x83af72,0x83af84),(0x83b3f6,0x83b456),(0x83b39c,0x83b3f6),(0x83afe6,0x83b184),(0x83b6c2,0x83b6d4)]
def main():
 raw=SOURCE.read_bytes();assert hashlib.sha256(raw).hexdigest()==PIN
 md=Cs(CS_ARCH_ARM,CS_MODE_THUMB|CS_MODE_MCLASS);functions=[];listing=[]
 for begin,end in SPANS:
  data=raw[begin-BIAS:end-BIAS];instructions=list(md.disasm(data,begin));assert sum(x.size for x in instructions)==len(data)
  functions.append({'start':hex(begin),'end_exclusive':hex(end),'bytes':len(data),'sha256':hashlib.sha256(data).hexdigest(),'calls':[{'address':hex(x.address),'target':x.op_str} for x in instructions if x.mnemonic=='bl']})
  listing.append('\nSPAN '+hex(begin)+'..'+hex(end))
  listing.extend(f'{x.address:08x} {x.bytes.hex():8} {x.mnemonic:8} {x.op_str}' for x in instructions)
 targets={a for a,_ in SPANS};branches=[];words=[]
 for off in range(0x450,len(raw)-4,2):
  address=BIAS+off;word=struct.unpack_from('<I',raw,off)[0]
  if word&~1 in targets or word in (0x40012000,0x40012024):words.append({'address':hex(address),'word':hex(word)})
  for x in md.disasm(raw[off:off+4],address,count=1):
   if x.mnemonic.startswith('b') and x.op_str.startswith('#'):
    try:destination=int(x.op_str[1:],0)
    except ValueError:continue
    if destination in targets:branches.append({'address':hex(address),'kind':x.mnemonic,'target':hex(destination),'bytes':x.bytes.hex()})
 literal_sites={int(w['address'],16) for w in words};consumers=[]
 for off in range(0x450,len(raw)-4,2):
  address=BIAS+off
  for x in md.disasm(raw[off:off+4],address,count=1):
   match=re.fullmatch(r'(r\d+), \[pc, #((?:0x)?[0-9a-f]+)\]',x.op_str)
   if x.mnemonic=='ldr' and match:
    destination=((address+4)&~3)+int(match[2],0)
    if destination in literal_sites:consumers.append({'address':hex(address),'instruction':x.mnemonic+' '+x.op_str,'literal_address':hex(destination),'value':hex(struct.unpack_from('<I',raw,destination-BIAS)[0])})
 exports=[BASE/'display-transport-port'/n for n in ('initial-disassembly.txt','frame-ownership-disassembly.txt','checkpoint.json','native-transport-checks.json','display-contract-review/README.md','display-contract-review/checks.json')]
 report={'source_sha256':PIN,'reviewed_functions':functions,'direct_reference_candidates':branches,'pointer_and_uart_literal_candidates':words,'literal_consumers':consumers,'aligned_static_scan_is_complete_indirect_reference_proof':False,'known_direct_path':['83af72','83b3f6','83b39c'],'known_display_entry_direct_callers':['838a1e','83b17e'],'only_known_lower_direct_call':'83b44e ->83b39c','unclosed_uart0_literal_contexts':['839662','83a17c','83b384','846d8a','846db8','846de2','846e2a'],'native_refresh_callback_pointer':'83b1f8 ->83afe7, loaded83b198','post_send_stub_existing_receipt':'display-transport-port/checkpoint.json records83adf6 bxLR/no frame cache','packet_bytes':18,'fifo_capacity_bytes':16,'poll_mask':'0x20','controller_interbyte_gap_tolerance_qualified':False,'all_native_writers_and_resource_ownership_qualified':False,'all_producer_contexts_qualified':False,'whole_packet_pump_install_qualified':False,'new_driver_code':False,'new_native_execution_or_device_operations':False,'bounded_scope_functions':5,'existing_evidence_sha256':{str(p.relative_to(ROOT)):hashlib.sha256(p.read_bytes()).hexdigest() for p in exports},'flash_ready':False}
 (HERE/'five-functions.txt').write_text('\n'.join(listing)+'\n');(HERE/'receipt.json').write_text(json.dumps(report,indent=2)+'\n')
 print(json.dumps({'functions':5,'direct_references':len(branches),'literal_candidates':len(words),'pump_install_qualified':False,'flash_ready':False}))
if __name__=='__main__':main()
