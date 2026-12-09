#!/usr/bin/env python3
"""Three bounded checks for an already-retired ordinary HID callback unit.

Only emulator memory receives stubs/poison. No production or firmware writes.
"""
from pathlib import Path
import hashlib, importlib.util, json, struct, sys
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_READ
from unicorn.arm_const import *

HERE=Path(__file__).resolve().parent; PARENT=HERE.parent; BASE=PARENT.parent
ROOT=BASE.parents[1]; BIAS=0x825fb0
PIN='2d0f480efde36a17bdd1896020fff2a4f2b3105da72077b1d0b9664a29aaf1c2'
CONTRACT_PIN='f1da2f8127b665902f46bb454106317a9abf2ae3d9c8fbf83a8e217d0a9c2f27'
SDK=Path('/tmp/orbit-r11c-sdk-reference/vendor/realtek/BEE3_SDK_V1.4.1/sdk')
sys.path.insert(0,str(PARENT))
import check_cold_init as cold
spec=importlib.util.spec_from_file_location('callback_existing_component',BASE/'display-transport-port/check_native_transport.py')
component=importlib.util.module_from_spec(spec);spec.loader.exec_module(component)
PATCHES=[(0x83a7a0,bytes.fromhex('042000020a307047')),
         (0x83a842,bytes.fromhex('ade7')),(0x83a8ac,bytes.fromhex('7047'))]
RANGES=[(0x83a7a8,0x83a842),(0x83a844,0x83a8ac),(0x83a8ae,0x83a934)]
REGIONS=[(0x83a7a0,0x83a842),(0x83a842,0x83a8ac),(0x83a8ac,0x83a934)]

def sha(data):return hashlib.sha256(data).hexdigest()
def intersects(address,size):return any(address<z and address+size>a for a,z in RANGES)

def install(cpu):
    for a,z in RANGES:cpu.mem_write(a,b'\xa5'*(z-a))
    for a,data in PATCHES:cpu.mem_write(a,data)
    def poison(c,access,a,size,value,user):assert not intersects(a,size),'Reclaimed callback read '+hex(a)
    def execute(c,a,size,user):assert not intersects(a,size),'Reclaimed callback execution '+hex(a)
    cpu.hook_add(UC_HOOK_MEM_READ,poison);cpu.hook_add(UC_HOOK_CODE,execute)

def main():
    original=ROOT/'firmware/original/R11C_1304/RT11C_1.00.17_251215.bin'
    raw=original.read_bytes();assert sha(raw)==PIN
    read=lambda a,n:raw[a-BIAS:a-BIAS+n]
    contract_path=PARENT/'retirement-contract.json'
    assert sha(contract_path.read_bytes())==CONTRACT_PIN
    contract=json.loads(contract_path.read_text())
    md=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    # Check1: exact function/stub boundaries and inherited observed reference closure.
    for a,z in REGIONS:
        instructions=list(md.disasm(read(a,z-a),a))
        assert sum(i.size for i in instructions)==z-a
    assert [i.mnemonic for i in md.disasm(PATCHES[0][1],PATCHES[0][0])]==['movs','lsls','adds','bx']
    branch=next(md.disasm(PATCHES[1][1],PATCHES[1][0]))
    assert branch.mnemonic=='b' and branch.op_str=='#0x83a7a0'
    assert next(md.disasm(PATCHES[2][1],PATCHES[2][0])).mnemonic=='bx'
    assert struct.unpack('<I',read(0x83a9ac,4))[0]==0x40a
    profile=SDK/'inc/bluetooth/profile/profile_server.h'; gap=SDK/'inc/bluetooth/gap/gap.h'; types=SDK/'inc/bluetooth/gap/bt_types.h'
    assert 'typedef void (*P_FUN_GATT_CCCD_UPDATE_CB)' in profile.read_text()
    assert 'APP_RESULT_ATTR_NOT_FOUND             = (ATT_ERR | ATT_ERR_ATTR_NOT_FOUND)' in gap.read_text()
    assert '#define ATT_ERR                 0x0400' in types.read_text()
    assert '#define ATT_ERR_ATTR_NOT_FOUND              0x0A' in types.read_text()
    refs=contract['callback_reference_closure']
    for entry,word in [(0x83a7a0,0x845e2c),(0x83a842,0x845e30),(0x83a8ac,0x845e34)]:
        assert refs[hex(entry)]['words']==[[word,entry|1]] and not refs[hex(entry)]['adrs']
    assert refs['0x83a7a0']['branches']==[[0x83a874,'b',0x83a828],[0x83a8aa,'b',0x83a828]]
    # Both real shared-epilogue callers are inside the retired write body.
    assert all(intersects(a,2) for a,_,_ in refs['0x83a7a0']['branches'])
    # Other branch-like matches are already qualified BL second halves or literal data.
    assert refs['0x83a842']['branches']==[[0x83a8ca,'bhi',0x83a8aa],[0x83a94c,'bhi',0x83a8aa],[0x83a996,'bhi',0x83a8aa]]
    assert refs['0x83a8ac']['branches']==[[0x83a9a8,'blt',0x83a8dc]]
    for a in (0x83a8c8,0x83a94a,0x83a994):
        instruction=next(md.disasm(read(a,4),a));assert instruction.mnemonic=='bl' and instruction.size==4
    assert struct.unpack('<I',read(0x83a9a8,4))[0]==0x20db98
    assert read(0x845e2c,12)==bytes.fromhex('a1a7830043a88300ada88300')
    # The independent source-pin witness is reused, never overwritten/rerun here.
    assert sha((PARENT/'cold-init-checks.json').read_bytes())==contract['cold_native_witness_sha256']

    # Check2: native invalid-attribute comparisons and retained failure/void ABI.
    ram,boot,_=component.stock.initialize(raw); abi=[]
    for entry in (0x83a7a0,0x83a842,0x83a8ac):
        for index in (0x7fff,0xffff):
            for patched in (False,True):
                cpu=component.stock.setup(raw,ram,boot)
                cpu.mem_write(0x20dba0,bytes(4));cpu.mem_write(0x20db9a,b'\0\0')
                cpu.mem_write(0x202000,b'\x5a'*64)
                cpu.mem_write(0x203000,struct.pack('<III',0x202000,0x202008,0x202010) if entry==0x83a7a0 else struct.pack('<III',16,0x202020,0x202030))
                guard=component.seed(cpu);before=bytes(cpu.mem_read(0x202000,64));state=bytes(cpu.mem_read(0x20db98,16))
                if patched:install(cpu)
                def hook(c,a,size,user):
                    if a==0x1000:c.emu_stop()
                    elif a==0x5aa8:component.returned(c,0x12345678)
                    elif a<0x40000:raise AssertionError('Unexpected callback helper '+hex(a))
                cpu.hook_add(UC_HOOK_CODE,hook)
                component.stock.call(cpu,entry,3,255,index,0)
                if entry!=0x83a8ac:assert cpu.reg_read(UC_ARM_REG_R0)==0x40a
                assert bytes(cpu.mem_read(0x202000,64))==before
                assert bytes(cpu.mem_read(0x20db98,16))==state
                component.preserved(cpu,guard)
                abi.append(dict(entry=hex(entry),index=index,retired_stub=patched,passed=True))
    # Known valid old attributes are now deliberately refused, without reading poisoned maps.
    for entry in (0x83a7a0,0x83a842):
        cpu=component.stock.setup(raw,ram,boot);install(cpu)
        cpu.hook_add(UC_HOOK_CODE,lambda c,a,size,user:c.emu_stop() if a==0x1000 else None)
        component.stock.call(cpu,entry,3,255,14,0)
        assert cpu.reg_read(UC_ARM_REG_R0)==0x40a
        abi.append(dict(entry=hex(entry),index=14,retired_stub=True,old_attribute_refused=True,passed=True))

    # Check3: NEW poisoned-callback cold comparisons, not the unchanged old suite.
    pages,evidence=cold.registration.captured_pages(); cold_cases=[]
    for fill in (b'\xa5',b'\x5a\x17\x8e\xc3'):
        baseline=cold.Cold(raw,pages,True,fill,0,6)
        changed=cold.Cold(raw,pages,True,fill,0,6);install(changed.cpu)
        for f in (baseline,changed):f.cold()
        assert baseline.read(cold.ram.GLOBAL_START,cold.ram.GLOBAL_END-cold.ram.GLOBAL_START)==changed.read(cold.ram.GLOBAL_START,cold.ram.GLOBAL_END-cold.ram.GLOBAL_START)
        assert baseline.read(cold.registration.TABLE,168)==changed.read(cold.registration.TABLE,168)
        assert baseline.registrations==changed.registrations and baseline.opaque==changed.opaque
        assert changed.read(0x209beb,1)==b'\xff' and changed.read(0x20db9a,2)==b'\0\0'
        cold_cases.append(dict(fill=fill.hex(),all_app_globals_identical=True,registry_prefix_identical=True,poisoned_callback_touches=0,passed=True))

    ranges=[dict(start=hex(a),end_exclusive=hex(z),bytes=z-a,sha256=sha(read(a,z-a)),file_offset=hex(a-BIAS)) for a,z in RANGES]
    guards=[dict(address=hex(a),expected=read(a,n).hex()) for a,n in [(0x83a79c,4),(0x83a934,48),(0x83a964,4),(0x83a9a8,32),(0x845e2c,12)]]
    result=dict(stock_sha256=PIN,qualification_scope='Cold-only extension of approved original mouse/digitizer/consumer service retirement; preserve custom keyboard and adjacent generic sender',
                qualified_for_offline_packing_tests=True,requires_root_review=True,
                overwrite_ranges=ranges,raw_capacity_bytes=sum(z-a for a,z in RANGES),capacity_at_four_byte_alignment=sum((z-((a+3)&~3))&~3 for a,z in RANGES),
                required_disable_patches=[dict(address=hex(a),expected=read(a,len(data)).hex(),replacement=data.hex()) for a,data in PATCHES],
                prerequisite_contract_sha256=CONTRACT_PIN,requires_existing_registration_stub='83a964:3eb51549->ff207047',
                unchanged_neighbor_guards=guards,callback_table_preserved=True,adjacent_generic_sender_preserved=True,
                abi_cases=abi,cold_poison_cases=cold_cases,callback_reference_closure=refs,
                static_limit='Existing complete aligned address-word/ADR/branch scan on exact original reused; false BL-half/literal ingress classified. Arbitrary computed interior references not globally disproved.',
                ordinary_sdk_sources={str(p):sha(p.read_bytes()) for p in (profile,gap,types)},
                source_hashes={str(p):sha(p.read_bytes()) for p in (Path(__file__),PARENT/'check_cold_init.py',PARENT/'check_retirement_contract.py',BASE/'display-transport-port/check_native_transport.py')},
                new_cold_substitutions='Existing cold fixture boundaries unchanged; no service callbacks installed or executed by cold init',
                live_hotpatch_qualified=False,production_changes=False,device_calls=0,flash_ready=False)
    (HERE/'callback-contract.json').write_text(json.dumps(result,indent=2)+'\n')
    print(json.dumps(dict(qualified_raw=result['raw_capacity_bytes'],qualified_aligned=result['capacity_at_four_byte_alignment'],abi_cases=len(abi),new_cold_comparisons=len(cold_cases),flash_ready=False)))

if __name__=='__main__':main()
