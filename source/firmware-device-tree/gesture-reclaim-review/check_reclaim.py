#!/usr/bin/env python3
"""Three bounded static checks; no source firmware/production writes."""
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
# Check1: complete boundaries and native sends in exactly five candidate bodies.
specs=[(0x829cec,0x829d22,0x829d1c,'mouse6'),(0x829d22,0x829d4c,0x829d46,'mouse neutral6'),
       (0x829d4c,0x829d9a,0x829d94,'digitizer8'),(0x829d9a,0x829dc4,0x829dbe,'consumer3'),
       (0x829dc4,0x829dec,0x829de6,'consumer neutral3')]
functions={};assembly=[]
for a,z,call,role in specs:
    raw=read(a,z-a);ins=list(md.disasm(raw,a))
    assert sum(i.size for i in ins)==len(raw)
    assert ins[0].mnemonic=='push' and ins[-1].mnemonic=='pop' and 'pc' in ins[-1].op_str
    calls=[i for i in ins if i.mnemonic=='bl']
    assert len(calls)==1 and calls[0].address==call and calls[0].op_str=='#0x83c0d2'
    functions[a]=dict(start=hex(a),end_exclusive=hex(z),bytes=z-a,role=role,
                      sha256=hashlib.sha256(raw).hexdigest(),direct_bl_encodings=[],absolute_pointer_candidates=[])
    assembly += [f'{i.address:08x} {i.bytes.hex():8} {i.mnemonic:7} {i.op_str}' for i in ins]
assert sum(f['bytes'] for f in functions.values())==256
# Check2: candidate direct callers, entry-pointer encodings and shared-pool users.
# Halfword scanning does not establish a complete CFG or indirect reachability.
pool_users=[]
for off in range(0x450,len(b)-4,2):
    a=BASE+off;i=next(md.disasm(b[off:off+4],a),None)
    if i and i.mnemonic=='bl':
        target=int(i.op_str[1:],16)
        if target in functions:functions[target]['direct_bl_encodings'].append(hex(a))
    word=struct.unpack_from('<I',b,off)[0]
    for target,f in functions.items():
        if word in (target,target|1):f['absolute_pointer_candidates'].append(hex(a))
    if i and i.mnemonic=='ldr' and '[pc, #' in i.op_str:
        lit=((a+4)&~3)+int(i.op_str.split('#')[1].split(']')[0],0)
        if 0x829dec<=lit<0x829dfc:pool_users.append(dict(instruction=hex(a),literal=hex(lit)))
assert sum(len(f['direct_bl_encodings']) for f in functions.values())==12
assert all(not f['absolute_pointer_candidates'] for f in functions.values())
assert all(0x829cec<=int(u['instruction'],16)<0x829dec for u in pool_users)
pool=[dict(address=hex(a),value=hex(struct.unpack('<I',read(a,4))[0])) for a in range(0x829dec,0x829dfc,4)]
assert [x['value'] for x in pool]==['0x20db9a','0x209bcc','0x209beb','0x20db9b']
# Check3: existing linker admits only the append range, not this stock block.
linker=ROOT/'analysis/r11c-1304-stock/image-layout/current-ring.ld';text=linker.read_text()
assert 'ORIGIN = 0x8471cc, LENGTH = 0x2e34' in text
assert 'ADDR(.rodata) + SIZEOF(.rodata) <= 0x84a000' in text
report=dict(source=str(SOURCE.relative_to(ROOT)),sha256=PIN,functions=list(functions.values()),
            conditional_code_bytes=256,conditional_pool_bytes=16,qualified_reclaim_bytes=0,
            literal_pool=pool,pool_pc_load_candidates=pool_users,
            linker_sha256=hashlib.sha256(linker.read_bytes()).hexdigest(),
            dec9_raw_overflow=291,conditional_272_still_short_by=19,
            gesture_only_callers_proved=False,complete_reference_proof=False,
            production_changes=False,firmware_modified=False,flash_ready=False)
(HERE/'reclaim-checks.json').write_text(json.dumps(report,indent=2)+'\n')
(HERE/'five-helpers.txt').write_text('\n'.join(assembly)+'\n')
print('PASS: pin/five bodies;12 call encodings/pool;append-only linker. Qualified0B;conditional256+16B.')
