#!/usr/bin/env python3
"""Bounded fallback-space feasibility; no additional range is approved here."""
from pathlib import Path
import hashlib, json, struct
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
SOURCE=ROOT/'firmware/original/R11C_1304/RT11C_1.00.17_251215.bin'
PIN='2d0f480efde36a17bdd1896020fff2a4f2b3105da72077b1d0b9664a29aaf1c2'
BASE=0x825fb0
b=SOURCE.read_bytes();assert hashlib.sha256(b).hexdigest()==PIN
md=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
def read(a,n):return b[a-BASE:a-BASE+n]
def ins(a):return next(md.disasm(read(a,4),a))
parents=[(0x838576,0x83860a),(0x83860a,0x838648),(0x838754,0x8387ca)]
# Check1: entry/interior references to all three remaining dispatchers.
refs={a:dict(direct_branch_encodings=[],address_words=[],adr_encodings=[]) for a,z in parents}
for off in range(0x450,len(b)-3,2):
    a=BASE+off;i=next(md.disasm(b[off:off+4],a),None)
    value=struct.unpack_from('<I',b,off)[0];hw=value&65535
    for lo,hi in parents:
        if lo<=value&~1<hi:refs[lo]['address_words'].append((a,value))
        if hw&0xf800==0xa000:
            target=((a+4)&~3)+(hw&255)*4
            if lo<=target<hi:refs[lo]['adr_encodings'].append((a,target))
        if i and i.mnemonic.startswith('b') and i.mnemonic not in ('bx','blx','bkpt','bics') and i.op_str.startswith('#'):
            target=int(i.op_str[1:],16)
            if lo<=target<hi and not lo<=a<hi:refs[lo]['direct_branch_encodings'].append((a,i.mnemonic,target))
assert refs[0x838576]['direct_branch_encodings']==[]
assert refs[0x83860a]['direct_branch_encodings']==[(0x838e0c,'b',0x838610)]
assert refs[0x838754]['direct_branch_encodings']==[(0x838808,'bvc',0x838770),(0x838a9a,'bl',0x838754)]
assert all(not x['address_words'] and not x['adr_encodings'] for x in refs.values())
# False references are a consumed word literal and an existing inline switch table.
assert struct.unpack('<I',read(0x838e0c,4))[0]==0xe000e400
assert ins(0x838db0).mnemonic=='ldr' and ins(0x838db0).op_str=='r3, [pc, #0x58]'
assert ins(0x8387fc).op_str=='#0x83e8fc'

# Check2: all observed lower report-helper consumers stay in these parents or
# the separately disabled trajectory callback; no shared GATT body is free space.
lower=json.loads((HERE/'reclaim-checks.json').read_text());assert lower['sha256']==PIN
helpers=lower['functions'];assert len(helpers)==5
for helper in helpers:
    for caller in map(lambda s:int(s,16),helper['direct_bl_encodings']):
        assert any(a<=caller<z for a,z in parents+[(0x838648,0x8386be)])
assert sum(z-a-2 for a,z in parents)==322
assert sum(x['bytes']-2 for x in helpers)+16==262

# Check3: preserve ordinary physical causes and identify the concrete remaining
# feature-origin gap, without treating unknown native actions as expendable.
expected={0x83b216:'0f20',0x833768:'0d20',0x838a88:'0d39'}
for a,raw in expected.items():assert read(a,2).hex()==raw
assert ins(0x83b218).op_str=='#0x838aca'
assert ins(0x83376a).op_str=='#0x838aca'
assert ins(0x838a9a).op_str=='#0x838754'
assert ins(0x838af2).op_str=='#0x827128'
assert ins(0x827326).op_str=='#0x838a58'
assert struct.unpack('<I',read(0x838b44,4))[0]==0x3cb # event value, not callback pointer
assert struct.unpack('<I',read(0x838b3c,4))[0]==0x20d82e
assert read(0x83373e,2).hex()=='70b5' and read(0x83378c,2).hex()=='70bd'
actions={0x838584:0x82c7c2,0x8385f6:0x829ea4,0x838604:0x82c8c2,
         0x838638:0x8347b6,0x838642:0x82c8c2,
         0x83879c:0x829ea4,0x8387b2:0x8347b6,0x8387ba:0x82c7c2,0x8387c4:0x82c8c2}
for a,target in actions.items():assert ins(a).op_str==f'#{target:#x}'
report=dict(stock_sha256=PIN,extra_qualified_bytes=0,
            conditional_extra_parent_bytes=322,conditional_extra_helper_and_pool_bytes=262,
            conditional_extra_total_bytes=584,conditional_four_byte_start_capacity=576,
            narrower_first_two_parents_plus_mouse_digitizer_helpers_bytes=374,
            parent_references={hex(k):v for k,v in refs.items()},
            nontrajectory_calls_that_would_be_removed={hex(k):hex(v) for k,v in actions.items()},
            known_physical_causes=['0x0f','0x11','0x12','0x13'],
            shared_event_record='20d82e',shared_post_call='838af2->827128(0,0x3cb)',
            shared_action_dispatch='827326->838a58',
            observed_cause_0d_producer='83373e..83378e;post at83376a',
            concrete_gap='Origin/normal feature role of cause0D producer83373e and first two callback-like dispatchers is not established; nontrajectory actions cannot be assumed gesture-exclusive.',
            production_changes=False,existing_820_contract_unchanged=True,flash_ready=False)
(HERE/'remaining-dispatch-checks.json').write_text(json.dumps(report,indent=2)+'\n')
print('PASS:3 parent reference maps;5 helper consumers;physical/shared action boundaries. '
      'Additional0B qualified;584B conditional pending concrete feature-origin proof.')
