#!/usr/bin/env python3
"""Static qualification of one disabled stock trajectory unit for packing tests.

Produces a contract only. No input image is patched and no native code executes.
"""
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
def read(a,n):
    off=a-BASE;assert 0<=off and off+n<=len(b)
    return b[off:off+n]
def instruction(a):return next(md.disasm(read(a,4),a))
def word(a):return struct.unpack('<I',read(a,4))[0]
def digest(a,z):return hashlib.sha256(read(a,z-a)).hexdigest()

# Check1: five parent functions, explicit compiler-switch data, exact boundaries.
parents=[(0x838576,0x83860a,'348c3296fea143ec356b4681c4946a1af46179aaffa403120c30307f360067fc'),
         (0x83860a,0x838648,'100367b67e565726f194bb6b4e1e3be1d8e84950d0a1f2d676c207fd6f98516d'),
         (0x838648,0x8386be,'61d046b76d0dd58ba01b1cb70b594a17f58db31f2f4ceb237acba34d8b1ff566'),
         (0x8386be,0x838754,'85eb77d58117ca76082216c6e57e88971d38dee40c38f658c01a6ab524650786'),
         (0x838754,0x8387ca,'fff3bba2580ba21ed0ca54a97823b66fe1f50fb6f2041dc134e91579f7701bed')]
switch_data=[(0x83859a,0x8385a6),(0x83861c,0x838628),(0x838764,0x838772)]
listing=[]
for a,z,pin in parents:
    assert digest(a,z)==pin and instruction(a).mnemonic=='push'
    assert instruction(z-2).mnemonic=='pop'
    cursor=a
    for lo,hi in [r for r in switch_data if a<=r[0]<z]+[(z,z)]:
        ins=list(md.disasm(read(cursor,lo-cursor),cursor))
        assert sum(i.size for i in ins)==lo-cursor
        assert all(i.size==2 or i.mnemonic=='bl' for i in ins)
        listing.extend(f'{i.address:08x} {i.bytes.hex():8} {i.mnemonic:7} {i.op_str}' for i in ins)
        if hi>lo:listing.append(f'{lo:08x} {read(lo,hi-lo).hex()} [compiler switch data]')
        cursor=hi

# Check2: every raw direct branch, address word, ADR and relevant PC literal load.
# Scanning is over inclusive aligned halfwords; data matches are classified below.
regions=[(0x838648,0x8386be),(0x8386be,0x838754),(0x845454,0x845680)]
branches=[];pointers=[];adrs=[];literal_users=[]
for off in range(0x450,len(b)-3,2):
    a=BASE+off;hw=struct.unpack_from('<H',b,off)[0];value=struct.unpack_from('<I',b,off)[0]
    i=next(md.disasm(b[off:off+4],a),None)
    for lo,hi in regions:
        if lo<=value&~1<hi:pointers.append((a,value))
        if hw&0xf800==0xa000:
            target=((a+4)&~3)+(hw&255)*4
            if lo<=target<hi:adrs.append((a,target))
        if i and i.mnemonic.startswith('b') and i.mnemonic not in ('bx','blx','bkpt','bics') and i.op_str.startswith('#'):
            target=int(i.op_str[1:],16)
            if lo<=target<hi and not lo<=a<hi:branches.append((a,i.mnemonic,target))
    if i and i.mnemonic=='ldr' and '[pc, #' in i.op_str:
        literal=((a+4)&~3)+int(i.op_str.split('#')[1].split(']')[0],0)
        if literal in (0x838954,0x838958,0x83895c):literal_users.append((a,literal))
assert branches==[(0x838794,'bl',0x8386be),(0x845a5e,'b',0x845474)]
# The second encoding is data inside the already-qualified current HID ReportMap.
hid=json.loads((HERE.parent/'hid-reuse-review/hid-reuse-checks.json').read_text())
assert hid['sha256']==PIN
mouse_map=hid['report_maps'][0]
assert mouse_map['address']=='0x845a00' and mouse_map['length']==147
assert hashlib.sha256(read(0x845a00,147)).hexdigest()==mouse_map['sha256']
data_branch_matches=[branches[1]]
branches=branches[:1]
assert sorted(pointers)==[(0x838954,0x8454f0),(0x838958,0x845620),(0x83895c,0x838649)]
assert adrs==[(0x8451f2,0x8454f8),(0x8451fa,0x845500)]
# Both ADR-like encodings are inside the already-qualified current CRC data table.
crc=[]
for value in range(256):
    c=value
    for _ in range(8):c=(c>>1)^ (0xa001 if c&1 else 0)
    crc.append(c)
assert tuple(crc)==struct.unpack('<256H',read(0x8450e8,512))
assert literal_users==[(0x8386dc,0x838954),(0x8386e4,0x838954),(0x8386f6,0x838954),
                      (0x838700,0x838958),(0x838714,0x838954),(0x83871e,0x838954),
                      (0x838730,0x838954),(0x83873a,0x838954),(0x83874a,0x83895c)]

# Check3: table extents, unused return value, retained boundaries and cold zero.
tables=[(0x845454,6,6),(0x845478,6,6),(0x84549c,7,6),(0x8454c6,7,6),
        (0x8454f0,13,8),(0x845558,13,8),(0x8455c0,12,8),(0x845620,12,8)]
for (a,n,stride),next_start in zip(tables,[t[0] for t in tables[1:]]+[0x845680]):
    assert a+n*stride==next_start
expected={0x8386d6:'0d22',0x8386e6:'6830',0x8386f0:'0c21',0x8386f8:'d030',
          0x83870e:'0622',0x838716:'9c38',0x838720:'7838',0x83872a:'0721',
          0x838732:'5438',0x83873c:'2a38',0x838646:'10bd',0x8386bc:'70bd',
          0x838752:'10bd',0x838754:'10b5',0x838798:'10bd',0x838a9e:'10e0',
          0x838ac2:'641e',0x838ac4:'dcd5',0x838ac6:'3ebd'}
for a,v in expected.items():assert read(a,2).hex()==v,(hex(a),read(a,2).hex(),v)
assert instruction(0x838794).op_str=='#0x8386be'
assert instruction(0x838a9a).op_str=='#0x838754'
assert instruction(0x83874e).op_str=='#0x829c90'
assert word(0x838950)==0x20d81c and word(0x83895c)==0x838649
assert word(0x826730)==0x5814 and word(0x826734)==0x208754
assert 0x208754<=0x20d814<0x20d82d<0x208754+word(0x826730)==0x20df68

ranges=[]
for a,z,pin in [(0x83864a,0x8386be,'037462799153db06b2abe572e1b96e31fa7683259d5e69251851d08772670f22'),
                (0x8386c0,0x838754,'15fdda03a7df2091201665d7b81d04172d03188e9018aa6ec03b8cedf22fbb08'),
                (0x845454,0x845680,'b6398a37c0b4fbebdda1e8f58a7654d228d6adf1fb2fc02d2dbb46a15ec3a980')]:
    assert digest(a,z)==pin
    ranges.append(dict(start=hex(a),end_exclusive=hex(z),bytes=z-a,sha256=pin,
                       original_file_offset=hex(a-BASE),kind='code' if a<0x840000 else 'trajectory data',
                       packing_input_may_be_code=True))
patches=[dict(address=hex(a),expected=before,replacement='7047',meaning='retain entry as BX LR')
         for a,before in [(0x838648,'70b5'),(0x8386be,'10b5')]]
neighbors=[dict(address=hex(a),expected=read(a,n).hex())
           for a,n in [(0x838646,2),(0x838754,2),(0x838950,16),(0x845450,4),(0x845680,8)]]
assert sum(r['bytes'] for r in ranges)==820
contract=dict(source=str(SOURCE.relative_to(ROOT)),sha256=PIN,
              qualified_for_offline_packing_tests=True,requires_root_review=True,
              qualification_scope='disable only native directional trajectory engine at cold firmware boot',
              overwrite_ranges=ranges,required_disable_patches=patches,unchanged_neighbor_guards=neighbors,
              all_other_stock_bytes_must_remain_unchanged=True,
              raw_capacity_bytes=820,capacity_if_each_range_start_aligned4=818,
              all_external_direct_branches=branches,branch_like_matches_classified_report_map_data=data_branch_matches,
              all_address_word_candidates=pointers,
              relevant_pc_literal_users=literal_users,adr_like_matches_classified_crc_data=adrs,
              trajectory_tables=[dict(start=hex(a),records=n,stride=stride,bytes=n*stride) for a,n,stride in tables],
              preserved_entries=['838648','8386be'],preserved_literals=['838950','838954','838958','83895c'],
              unchanged_state='20d814..20d82d lies in original cold-zero BSS208754..20df68',
              direct_call_result_unused=True,concrete_unresolved_ingress=[],
              static_limit='arbitrary computed interior addresses are not globally disproved; no such ingress was observed',
              live_hotpatch_qualified=False,hardware_tested=False,production_changes=False,flash_ready=False)
(HERE/'trajectory-reclaim-contract.json').write_text(json.dumps(contract,indent=2)+'\n')
(HERE/'five-parents.txt').write_text('\n'.join(listing)+'\n')
print('PASS:5 parent boundaries;all observed references;8 table extents/return ABI/cold BSS. '
      '820B offline packing contract with2 retained BX-LR entries;no firmware patched.')
