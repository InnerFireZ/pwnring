#!/usr/bin/env python3
"""Static data/return/ref closure; conditional proposal only, no patched image."""
from pathlib import Path
import hashlib,json,struct
from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
HERE=Path(__file__).resolve().parent;ROOT=HERE.parents[4];BASE=ROOT/'analysis/r11c-1304-stock';BIAS=0x825fb0
sha=lambda p:hashlib.sha256(p.read_bytes()).hexdigest()
PINS=((0x83f820,24,'ac5260192148dfe7b169aa2ef95aecb45bb5a6046507de8f0cd244cd689f807a'),
 (0x83e8fc,26,'52e0ea5004bcc3e4c72008eeb0c33f671d27bfcc5f848adb228107fb90119165'),
 (0x833dca,26,'c905b48a8a70427e2749f81b9c85d1b75413e52f3ab8810be2620f6c4f9fb25c'),
 (0x827448,34,'69fc7b65639223bda567ec359f132074d1d4bcd7c454f83526ed7251eef0fa1a'),
 (0x8309e8,12,'ed8cfb008e24285742426a4f74406cde0ea9400dab2942d27acfcafe3b7492b1'),
 (0x830af0,14,'d12178b8ecbc16bd8d62a2741a09bb32be31f500664306a6b23b94811f354679'))
def main():
    original=ROOT/'firmware/original/R11C_1304/RT11C_1.00.17_251215.bin';assert sha(original)=='2d0f480efde36a17bdd1896020fff2a4f2b3105da72077b1d0b9664a29aaf1c2';raw=original.read_bytes()
    read=lambda a,n:raw[a-BIAS:a-BIAS+n];decoder=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    for a,n,pin in PINS:assert hashlib.sha256(read(a,n)).hexdigest()==pin
    ins={i.address:(i.mnemonic,i.op_str) for a,n,pin in PINS for i in decoder.disasm(read(a,n),a)}
    assert ins[0x83f824]==('strb','r0, [r2, #6]') and ins[0x83f830]==('strb','r1, [r2, #1]')
    assert struct.unpack('<I',read(0x83f838,4))[0]==0x208598
    assert ins[0x8309ec]==('movs','r0, #1') and ins[0x830af4][0]=='ldr' and ins[0x830af6]==('movs','r0, #0')
    # The exact producer prefix and return remain original; only this call is proposed omitted.
    assert read(0x83f832,4).hex()=='fff775f9'
    nop=bytes.fromhex('c046c046');assert [(i.mnemonic,i.op_str) for i in decoder.disasm(nop,0x83f832)]==[('mov','r8, r8')]*2
    table=read(0x83eb30,8);assert table.hex()=='0528282804043900'
    targets=[(0x83eb31+2*table[1+(mode if mode<table[0] else table[0])])&~1 for mode in range(256)]
    assert set(targets)=={0x83eb38,0x83eb80,0x83eba2}
    # Existing coefficient helper stores and literal bindings, excluding its inline switch data.
    body=[i for a,z in ((0x83eb20,0x83eb30),(0x83eb38,0x83ebbc)) for i in decoder.disasm(read(a,z-a),a)]
    stores=[(i.address,i.mnemonic,i.op_str) for i in body if i.mnemonic.startswith(('str','stm'))]
    assert stores==[(0x83eb6c,'strb','r0, [r5, #6]'),(0x83eb94,'strb','r0, [r5, #6]'),(0x83eb9e,'strb','r0, [r5, #5]'),(0x83ebb6,'strb','r0, [r5, #6]')]
    assert struct.unpack('<I',read(0x83ebc4,4))[0]==0x20dbdc
    assert ins[0x827448]==('mov','r1, r0') and ins[0x827450]==('cmp','r0, #0')
    assert ins[0x827454]==('movs','r2, #0x21') and ins[0x827458]==('str','r2, [sp]')
    assert ins[0x82745a]==('subs','r3, #0x15') and ins[0x82745c]==('movs','r2, #0') and ins[0x82745e]==('bl','#0x12ed6')
    assert all('ip' not in operands and 'r12' not in operands for mnemonic,operands in [ins[a] for a in range(0x827448,0x82746a,2) if a in ins])
    sdk=Path('/tmp/orbit-r11c-sdk-reference/vendor/realtek/BEE3_SDK_V1.4.1/sdk');header=sdk/'inc/os/os_msg.h';mapping=sdk/'board/evb/ble_peripheral/gcc/build/app.map'
    assert 'bool os_msg_send_intern(void *p_handle, void *p_msg, uint32_t wait_ms,\n                        const char *p_func, uint32_t file_line);' in header.read_text()
    assert 'os_msg_send_intern = 0x12ed7' in mapping.read_text()
    refs_path=HERE.parent/'helper-liveness-review/checks.json';refs=json.loads(refs_path.read_text());assert refs['original_sha256']==sha(original)
    assert refs['checker_sha256']==sha(refs_path.parent/'check_references.py')
    assert struct.unpack('<I',read(0x83eb1c,4))[0]==0x20dd44
    assert any(item['address']=='0x83eb1c' and item['word']=='0x20dd44' and item['pc_loads']==['0x83ea88'] for item in refs['literal_word_false_branches'])
    prior=HERE.parent/'reclaim-contract.json';assert sha(prior)=='f4e3be9b1ac66cbdb0bdd2a1e597245cf6d17b50dda7325d7c97f1257ede5a3e';contract=json.loads(prior.read_text())
    emitter_path=HERE.parent/'emitter-leaf-review/root-range-review.json';emitter=json.loads(emitter_path.read_text());assert emitter['root_reviewed_aligned_bytes']==140 and emitter['prior_contract_sha256']==sha(prior)
    retired=[(int(r['start'],16),int(r['end_exclusive'],16)) for r in contract['potential_overwrite_ranges']+emitter['ranges']]
    inside=lambda a,ranges:any(x<=a<z for x,z in ranges)
    dead=[]
    for entry,end in ((0x83eb20,0x83ebd0),(0x83e918,0x83e94c)):
        incoming=[r for r in refs['observed_original_references'][hex(entry)]['branches'] if not entry<=r[0]<end]
        remaining=[r for r in incoming if r[0] not in (0x83f832,0x83eb1c) and not inside(r[0],retired+dead)]
        assert not remaining,remaining
        helper=refs['observed_original_references'][hex(entry)];assert not helper['words'] and not helper['adr'] and all(entry<=r[0]<end for r in helper['literal_loads'])
        dead.append((entry,end))
    assert not inside(0x8330c6,retired+dead)
    ranges=[dict(start=hex(a),end_exclusive=hex(z),bytes=z-a,sha256=hashlib.sha256(read(a,z-a)).hexdigest()) for a,z in dead]
    assert sum(r['bytes'] for r in ranges)==228
    neighbors=[dict(address=hex(a),expected=read(a,n).hex()) for a,n in ((0x83eb1c,4),(0x83ebd0,8),(0x83e914,4),(0x83e94c,8))]
    assert next(p for p in contract['required_retained_prefixes'] if p['address']=='0x83f0e8')['bytes']==48
    pins=json.loads((BASE/'runtime-port/release-status.json').read_text())['sources_sha256'];assert len(pins)==195 and all(sha(ROOT/n)==v for n,v in pins.items())
    report=dict(original_sha256=sha(original),source_body_pins=[dict(address=hex(a),bytes=n,sha256=p) for a,n,p in PINS],
      slice1_new_bodies=['83f820','83e8fc','833dca'],separately_authorized_publisher='827448',downstream_os_body_followed=False,
      producer_profile_writes_preserved=['20859e=low8(inputR0)','208599=inputR1 if uint32(inputR1-40)<61 else65'],
      retained_continuations=['8309ec overwritesR0 with1, retained833dca constructs same message','830af4 reloadsR1;830af6 overwritesR0 with0'],
      publisher_input_liveness=dict(R0='message pointer needed',R1='overwritten by MOVR1,R0',R2='defined21 then0 beforeOS',R3='temporary push; overwritten stack and R3 beforeOS; nullpath only restores it',R12='not read; not a parameter of supplied5-argumentABI',flags='CMPqueue fully defines beforebranch'),
      public_os_api=dict(header=str(header),header_sha256=sha(header),map=str(mapping),map_sha256=sha(mapping),name='os_msg_send_intern',argument_count=5,behavior_or_delivery_proved=False),
      exact_producer_proposal=dict(address='0x83f832',expected='fff775f9',proposed='c046c046',meaning='two non-flag-setting MOVR8,R8 instructions; original profile prefix/literal/stack-return unchanged',applied=False),
      conditional_whole_ranges=ranges,conditional_whole_bytes=228,optional_preserved_entry_start4_interiors=[dict(start=hex(a+4),end_exclusive=hex(z),bytes=z-a-4) for a,z in dead],optional_interior_bytes=220,
      neighbor_guards=neighbors,abs_getter83f594_retained=True,independent8330c6_untouched=True,independent83ebd0_and_mixed_accumulators_untouched=True,DC28_and_EWMA48_preserved=True,
      preconditions=['Exact676guards+conditional140retirement accepted and enforced','Root independently reviews producer call omission and chosen helperentry treatment','Final linked reference/prefix/ordinary ABI checks, no new ingress','Existing retained numeric primitive contracts unchanged'],
      prior676_contract_sha256=sha(prior),conditional140_review_sha256=sha(emitter_path),reused_reference_receipt_sha256=sha(refs_path),
      static_limit='Observed branch/PC-load/ADR/all-byte-word refs; arbitrary computed ingress not globally disproved',
      qualified_reclaim_bytes=0,root_review_required=True,prior_contract_edited=False,source_image_patched=False,packing=False,native_or_rom_execution=False,old9800suite_rerun=False,canonical195_inputs_unchanged=True,checker_sha256=sha(Path(__file__)),flash_ready=False)
    (HERE/'proposal-checks.json').write_text(json.dumps(report,indent=2)+'\n');print('PASS: exact profile writes/return uses/publisher arguments;conditionalEB20+E918228B;F594retained;0qualified/no patch')
if __name__=='__main__':main()
