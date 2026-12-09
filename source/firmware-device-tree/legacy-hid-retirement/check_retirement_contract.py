#!/usr/bin/env python3
"""Current-stock17 legacy HID data retirement: static closure + pinned cold witness.

Creates a review contract only. Original/production firmware is never modified.
"""
from pathlib import Path
import hashlib,json,struct
from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
HERE=Path(__file__).resolve().parent
BASE_DIR=HERE.parent
ROOT=BASE_DIR.parents[1]
SOURCE=ROOT/'firmware/original/R11C_1304/RT11C_1.00.17_251215.bin'
PIN='2d0f480efde36a17bdd1896020fff2a4f2b3105da72077b1d0b9664a29aaf1c2'
b=SOURCE.read_bytes();assert hashlib.sha256(b).hexdigest()==PIN
BASE=0x825fb0;LO=0x845a00;HI=0x845e2c
md=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
def read(a,n):
    off=a-BASE;assert 0<=off and off+n<=len(b)
    return b[off:off+n]
def word(a):return struct.unpack('<I',read(a,4))[0]
def ins(a):return next(md.disasm(read(a,4),a))
def sha(a,z):return hashlib.sha256(read(a,z-a)).hexdigest()

# Check1: exact maps/gap/27-record table, registration failure ABI and neighbors.
hid=json.loads((BASE_DIR/'hid-reuse-review/hid-reuse-checks.json').read_text())
assert hid['sha256']==PIN and len(hid['attributes'])==27
assert [(m['address'],m['length']) for m in hid['report_maps']]==[('0x845a00',147),('0x845a93',163)]
for m in hid['report_maps']:
    assert hashlib.sha256(read(int(m['address'],16),m['length'])).hexdigest()==m['sha256']
assert read(0x845b36,2)==b'\0\0' and 0x845b38+27*28==HI
assert sha(LO,HI)=='6be65d25a8adce00abaf39678d3b96f03030603e1c2ca211459db918f448fc5d'
assert read(0x83a964,4).hex()=='3eb51549'
assert read(0x83a998,2).hex()=='ff20' # native failed-registration ID is255
assert ins(0x82d822).op_str=='#0x83a964' and read(0x82d826,2).hex()=='2071'
assert word(0x82d8b0)-6+4==0x209beb
assert [word(a) for a in (0x845e2c,0x845e30,0x845e34)]==[0x83a7a1,0x83a843,0x83a8ad]
assert read(0x845984,6).hex()=='020800280f18' # preserved neighboring Battery Service
assert [word(a) for a in (0x8459f4,0x8459f8,0x8459fc)]==[0x83a65b,0,0x83a6b5]

# Check2: every aligned address word/ADR/branch encoding and literal consumer.
callback_regions=[(0x83a7a0,0x83a842),(0x83a842,0x83a8ac),(0x83a8ac,0x83a934),(0x83a964,0x83a9a8)]
words=[];adrs=[];branches=[];loads=[];callback_refs={a:dict(branches=[],words=[],adrs=[]) for a,z in callback_regions}
for off in range(0x450,len(b)-3,2):
    a=BASE+off;w=struct.unpack_from('<I',b,off)[0];h=w&65535;i=next(md.disasm(b[off:off+4],a),None)
    target=None
    if i and i.mnemonic.startswith('b') and i.mnemonic not in ('bx','blx','bkpt','bics') and i.op_str.startswith('#'):
        target=int(i.op_str[1:],16)
    adr=((a+4)&~3)+(h&255)*4 if h&0xf800==0xa000 else None
    if LO<=w&~1<HI:words.append((a,w))
    if adr is not None and LO<=adr<HI:adrs.append((a,adr))
    if target is not None and LO<=target<HI and not LO<=a<HI:branches.append((a,i.mnemonic,target))
    if i and i.mnemonic=='ldr' and '[pc, #' in i.op_str:
        literal=((a+4)&~3)+int(i.op_str.split('#')[1].split(']')[0],0)
        if literal in (0x83a9b0,0x83a9bc,0x83a9c4,0x845e2c,0x845e30,0x845e34):loads.append((a,literal))
    for lo,hi in callback_regions:
        if lo<=w&~1<hi:callback_refs[lo]['words'].append((a,w))
        if adr is not None and lo<=adr<hi:callback_refs[lo]['adrs'].append((a,adr))
        if target is not None and lo<=target<hi and not lo<=a<hi:callback_refs[lo]['branches'].append((a,i.mnemonic,target))
assert words==[(0x83a9b0,0x845a00),(0x83a9bc,0x845e00),(0x83a9c4,0x845b38)]
assert loads==[(0x83a7fe,0x83a9b0),(0x83a806,0x83a9b0),(0x83a966,0x83a9bc),(0x83a970,0x83a9bc),(0x83a978,0x83a9c4)]
assert adrs==[(0x84597c,0x845b24),(0x845980,0x845a40),(0x8459f4,0x845b64),(0x8459fc,0x845cd4),
              (0x845a96,0x845aa8),(0x845a9c,0x845b28),(0x845ae8,0x845af0)]
assert branches==[(0x845f54,'b',0x845b20),(0x845f56,'b',0x845d26),(0x8460c8,'b',0x845a94),(0x8460ca,'b',0x845c98)]
# External ADR patterns are low halfwords of preserved neighboring GATT callback words.
assert [word(a) for a in (0x84597c,0x845980,0x8459f4,0x8459fc)]==[0x83a469,0x83a52f,0x83a65b,0x83a6b5]
# Branch patterns are bytes in preserved lookup arrays, consumed as data by LDRB.
assert word(0x841844)==0x845ea0 and word(0x843a9c)==0x845fc0
assert ins(0x8414c8).mnemonic=='ldr' and ins(0x8414cc).mnemonic=='ldrb'
assert ins(0x84394e).mnemonic=='ldr' and ins(0x843952).mnemonic=='ldrb'
assert callback_refs[0x83a7a0]['words']==[(0x845e2c,0x83a7a1)]
assert callback_refs[0x83a842]['words']==[(0x845e30,0x83a843)]
assert callback_refs[0x83a8ac]['words']==[(0x845e34,0x83a8ad)]
assert callback_refs[0x83a964]['words']==[]
assert callback_refs[0x83a964]['branches']==[(0x82d822,'bl',0x83a964)]
assert all(not v['adrs'] for v in callback_refs.values())
assert callback_refs[0x83a7a0]['branches']==[(0x83a874,'b',0x83a828),(0x83a8aa,'b',0x83a828)]
assert callback_refs[0x83a842]['branches']==[(0x83a8ca,'bhi',0x83a8aa),(0x83a94c,'bhi',0x83a8aa),(0x83a996,'bhi',0x83a8aa)]
assert callback_refs[0x83a8ac]['branches']==[(0x83a9a8,'blt',0x83a8dc)]
for a in (0x83a8c8,0x83a94a,0x83a994):assert ins(a).size==4 and ins(a).mnemonic=='bl'
assert word(0x83a9a8)==0x20db98 # the remaining callback branch pattern is state-pointer data

# Check3: pin the independent native cold-init witness, without repeating its suite.
cold_path=HERE/'cold-init-checks.json';cold=json.loads(cold_path.read_text())
assert cold['original_sha256']==PIN and len(cold['cases'])==12 and cold['original_corruption_rejections']==3
assert cold['legacy_entry_patch_emulator_only']==dict(address='0x83a964',expected='3eb51549',replacement='ff207047')
assert hashlib.sha256((HERE/'check_cold_init.py').read_bytes()).hexdigest()==cold['script_sha256']
for name,digest in cold['dependency_source_sha256'].items():
    assert hashlib.sha256((BASE_DIR/name).read_bytes()).hexdigest()==digest,name
assert sum(case['legacy_cold_senders_refused'] for case in cold['cases'])==60
for case in cold['cases']:
    assert case['stored_app_id_bytes_with_modeled_auxiliary'][4]==255
    assert case['other_app_globals_identical'] and case['retained_entry_returns_invalid_id'] and case['registers_sp_redzones_preserved']
    assert case['native_registered_count_before']==case['native_registered_count_after']+1
assert cold['custom_registration_boundary_executed'] and cold['custom_attributes_fixture_only']
assert not cold['custom_keyboard_runtime_initialization_executed'] and not cold['hardware_tested'] and not cold['flash_ready']

guards=[dict(address=hex(a),expected=read(a,n).hex()) for a,n in
        [(0x8459f4,12),(0x845e2c,12),(0x83a960,4),(0x83a968,8),(0x83a9a8,32),(0x82d820,10)]]
contract=dict(source=str(SOURCE.relative_to(ROOT)),stock_sha256=PIN,
    qualified_for_offline_packing_tests=True,requires_root_review=True,
    qualification_scope='Retire only original mouse/digitizer/consumer HID service at cold firmware boot; keep custom keyboard HID',
    overwrite_ranges=[dict(start=hex(LO),end_exclusive=hex(HI),bytes=HI-LO,file_offset=hex(LO-BASE),
                           sha256=sha(LO,HI),kind='retired legacy HID ReportMaps/gap/attributes',packing_input_may_be_code=True)],
    required_disable_patches=[dict(address='0x83a964',expected='3eb51549',replacement='ff207047',meaning='MOVS R0,#255;BX LR, preserved invalid-service return')],
    unchanged_neighbor_guards=guards,raw_capacity_bytes=1068,capacity_at_four_byte_alignment=1068,
    all_other_stock_bytes_must_remain_unchanged=True,
    real_address_words=words,real_literal_consumers=loads,callback_reference_closure={hex(k):v for k,v in callback_refs.items()},
    false_adr_patterns_in_preserved_GATT_pointer_data_or_retired_maps=adrs,
    false_branch_patterns_in_preserved_lookup_data=branches,
    preserved_callback_table=dict(start='0x845e2c',end_exclusive='0x845e38'),
    legacy_id='209beb=255',legacy_subscription_flags='20db9a/20db9b stay cold-zero',
    custom_service_id='dynamically returned4 instead of old appended5; never hardcode',
    cold_native_witness_sha256=hashlib.sha256(cold_path.read_bytes()).hexdigest(),
    cold_native_cases=12,cold_sender_refusals=60,original_corruption_rejections=3,
    concrete_unresolved_ingress=[],
    static_limit='No observed alternate registration/read-callback ingress; arbitrary computed interior references are not globally disproved.',
    live_hotpatch_qualified=False,custom_keyboard_full_boot_proven=False,hardware_tested=False,
    existing_820B_contract_unchanged=True,production_changes=False,flash_ready=False)
(HERE/'retirement-contract.json').write_text(json.dumps(contract,indent=2)+'\n')
listing=[]
for a,z in [(0x83a7a0,0x83a842),(0x83a842,0x83a8ac),(0x83a8ac,0x83a934),(0x83a964,0x83a9a8)]:
    for i in md.disasm(read(a,z-a),a):listing.append(f'{i.address:08x} {i.bytes.hex():8} {i.mnemonic:7} {i.op_str}')
(HERE/'legacy-callback-sites.txt').write_text('\n'.join(listing)+'\n')
print('PASS:1068B maps/table boundary+return ABI;observed reference/callback closure;12 native cold comparisons/60 sender refusals witness. Offline contract only.')
