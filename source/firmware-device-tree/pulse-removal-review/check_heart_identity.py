#!/usr/bin/env python3
"""Tie the menu to a named supplied phone protocol; never operate a sensor."""
from pathlib import Path
import hashlib,json,re,struct
from unicorn import Uc,UC_ARCH_ARM,UC_MODE_THUMB,UC_MODE_MCLASS,UC_HOOK_CODE
from unicorn.arm_const import *

HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
STOCK=ROOT/'firmware/original/R11C_1304/RT11C_1.00.17_251215.bin'
APK=ROOT/'QRing_1.0.0.35_APKPure.apk'
SOURCE=HERE/'StartHeartRateReq.java'
STOCK_PIN='2d0f480efde36a17bdd1896020fff2a4f2b3105da72077b1d0b9664a29aaf1c2'
APK_PIN='7199703c7c857b849675272fb8dca7ecfbe0b5b19d7f4650f64536d69ac902a1'
SOURCE_PIN='63445797f4b5ba437ec120ceaa1c0996fc02167cd203014eb56bebeec6b88002'
BASE=0x825fb0

def execute(raw,entry,args,request_type=None,stop_at_getter=False,getter_mode=0):
    cpu=Uc(UC_ARCH_ARM,UC_MODE_THUMB|UC_MODE_MCLASS)
    cpu.mem_map(0x820000,0x30000);cpu.mem_write(BASE,raw)
    cpu.mem_map(0x200000,0x20000);cpu.mem_map(0x1000,0x40000)
    cpu.mem_write(0x1000,b'\x00\xbe')
    word=lambda a:struct.unpack_from('<I',raw,a-BASE)[0]
    gate=word(0x82b5f0)
    cpu.mem_write(gate+2,struct.pack('<H',1));cpu.mem_write(gate+0x10,struct.pack('<I',1))
    assert word(0x83592c)==0x20bdec
    cpu.mem_write(0x20bdee,bytes([79]));cpu.mem_write(0x20bdf0,bytes([getter_mode]));cpu.mem_write(0x20bdf8,bytes([61]))
    frame=None
    if request_type is not None:
        frame=bytearray(16);frame[:3]=bytes([0x69,request_type,0 if request_type<3 else 0x25])
        frame[15]=sum(frame[:15])&255;cpu.mem_write(0x202000,bytes(frame))
    saved=(UC_ARM_REG_R4,UC_ARM_REG_R5,UC_ARM_REG_R6,UC_ARM_REG_R7)
    for i,reg in enumerate(saved):cpu.reg_write(reg,0x12340000+i)
    for reg,value in zip((UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_R2,UC_ARM_REG_R3),args):cpu.reg_write(reg,value)
    cpu.reg_write(UC_ARM_REG_SP,0x203000);cpu.reg_write(UC_ARM_REG_LR,0x1001)
    calls,packets,stopped=[],[],[]
    external={0x828cce,0x136bc,0x13694,0x8358c0,0x833dca,0x82a16c,0x82df68,0x83afc4}
    def hook(c,address,length,unused):
        if address==0x1000:c.emu_stop();return
        if stop_at_getter and address in (0x83590c,0x834158):stopped.append(address);c.emu_stop();return
        if address in external:
            values=[c.reg_read(r) for r in (UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_R2,UC_ARM_REG_R3)]
            calls.append((address,values));result=0 if address==0x828cce else 1
            if address==0x82a16c:
                assert values[1]==15;result=sum(c.mem_read(values[0],15))&255
            if address==0x82df68:packets.append(bytes(c.mem_read(values[0],16)))
            c.reg_write(UC_ARM_REG_R0,result);c.reg_write(UC_ARM_REG_PC,c.reg_read(UC_ARM_REG_LR))
        else:
            assert any(a<=address<b for a,b in ((0x82b3f0,0x82b5e4),(0x83af84,0x83afc4),(0x82a35a,0x82a3b6),(0x83590c,0x83591c))),hex(address)
    cpu.hook_add(UC_HOOK_CODE,hook);cpu.emu_start(entry|1,0,count=3000)
    assert cpu.reg_read(UC_ARM_REG_SP)==0x203000
    assert [cpu.reg_read(r) for r in saved]==[0x12340000+i for i in range(4)]
    assert bool(stopped) if stop_at_getter else cpu.reg_read(UC_ARM_REG_PC)==0x1000
    if frame is not None:assert bytes(cpu.mem_read(0x202000,16))==frame
    return calls,packets,stopped,cpu.reg_read(UC_ARM_REG_R0)

def main():
    raw=STOCK.read_bytes();assert hashlib.sha256(raw).hexdigest()==STOCK_PIN
    assert hashlib.sha256(APK.read_bytes()).hexdigest()==APK_PIN
    source=SOURCE.read_bytes();assert hashlib.sha256(source).hexdigest()==SOURCE_PIN
    text=source.decode()
    for name,value in (('TYPE_HEARTRATE',1),('TYPE_REALTIMEHEARTRATE',6),('TYPE_BLOODOXYGEN',3)):
        assert re.search(r'\b'+name+r'\s*=\s*'+str(value)+r'\s*;',text)
    assert 'super((byte) 105)' in text and 'new byte[]{this.type, this.sub}' in text
    cases=[]
    for kind,page,mask,getter in ((1,3,1,0x83590c),(3,7,0x20,0x834158)):
        calls,packets,_,_=execute(raw,0x82b3f0,(0x202000,),request_type=kind)
        assert [args[0] for address,args in calls if address==0x833dca]==[mask]
        assert len(packets)==1 and packets[0][:2]==bytes([0x69,kind])
        calls,_,_,_=execute(raw,0x83af84,(1,page))
        assert [args[0] for address,args in calls if address==0x833dca]==[mask]
        _,_,stopped,_=execute(raw,0x82a35a,(0,kind),stop_at_getter=True)
        assert stopped==[getter]
        cases.append(dict(named_type=kind,menu_page=page,native_start_mask=mask,native_telemetry_getter=hex(getter),request_ack_checked=True,passed=True))
    for mode,expected in ((0,61),(2,79)):
        _,_,_,value=execute(raw,0x83590c,(),getter_mode=mode);assert value==expected
    report=dict(stock_sha256=STOCK_PIN,apk_sha256=APK_PIN,phone_source_sha256=SOURCE_PIN,
        checker_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        tool='Targeted JADX1.5.6 class export plus actual stock Thumb execution',cases=cases,native_cases=8,
        heart_page_identity_qualified=True,heart_page=3,control_page=7,no_health_accuracy_claim=True,reclaimed_pulse_bytes=0,
        substitutions=['local ordinary readiness/timer context and valid request frames','charging flag,timer stop/restart,marker setter,display cleanup','sensor request API records masks without hardware action','checksum and UART receiver'],
        not_proved=['dedicated reclaimable heart-only algorithm ranges','actual sensor operation','production menu integration'],
        firmware_modified=False,hardware_tested=False,flash_ready=False)
    (HERE/'heart-identity-checks.json').write_text(json.dumps(report,indent=2)+'\n')
    print('PASS:8 native mapping/getter cases;named heart type1 maps to menu3/mask1/getter83590c;blood-oxygen control distinct')

if __name__=='__main__':main()
