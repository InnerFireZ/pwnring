#!/usr/bin/env python3
"""Offline fixed heart-menu proposal tied to the root-qualified named-source identity."""
from pathlib import Path
import hashlib,json,struct,sys
from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB,CS_MODE_MCLASS
from unicorn import UC_HOOK_CODE
from unicorn.arm_const import *
sys.dont_write_bytecode=True
HERE=Path(__file__).resolve().parent;BASE=HERE.parent
sys.path.insert(0,str(BASE/'platform-port'));import check_stock_ports as stock
sys.path.insert(0,str(BASE/'runtime-port'));from stock17_name_check import bl
PIN='2d0f480efde36a17bdd1896020fff2a4f2b3105da72077b1d0b9664a29aaf1c2'
BIAS=0x825fb0
SAVED=[UC_ARM_REG_R4,UC_ARM_REG_R5,UC_ARM_REG_R6,UC_ARM_REG_R7,UC_ARM_REG_R8,UC_ARM_REG_R9,UC_ARM_REG_R10,UC_ARM_REG_R11]
INCREMENT=bytes.fromhex('401cc0b2032800d105207047')
RESTORE=bytes.fromhex('6879032801d10520687100287047')
PINS={0x83b218:'fdf757fc',0x83b224:'401cc0b2',0x83b24e:'68790028',0x83b2a6:'0321',
      0x83afe6:'f0b585b0',0x83b072:'7878b070',0x83b108:'0328',0x83b114:'0329',
      0x83af9c:'0120',0x83afa0:'2020',0x83b120:'0221',0x83b162:'0220'}

def identity():
    receipt=HERE/'heart-identity-checks.json';checker=HERE/'check_heart_identity.py'
    data=receipt.read_bytes();assert hashlib.sha256(data).hexdigest()=='fb33cef9fda4e29817d35f70d8ae2d2eb795579e35dfe82f7948b104813c552f'
    result=json.loads(data)
    assert result['stock_sha256']==PIN and result['heart_page_identity_qualified'] is True
    assert result['heart_page']==3 and result['control_page']==7 and result['native_cases']==8
    assert all(c['passed'] for c in result['cases'])
    assert hashlib.sha256(checker.read_bytes()).hexdigest()==result['checker_sha256']
    assert hashlib.sha256((HERE/'StartHeartRateReq.java').read_bytes()).hexdigest()==result['phone_source_sha256']
    apk=BASE.parents[1]/'QRing_1.0.0.35_APKPure.apk'
    assert hashlib.sha256(apk.read_bytes()).hexdigest()==result['apk_sha256']
    return {'receipt_sha256':hashlib.sha256(data).hexdigest(),'checker_sha256':result['checker_sha256'],
      'phone_source_sha256':result['phone_source_sha256'],'apk_sha256':result['apk_sha256'],'native_cases':8}

def qualify(raw):
    assert hashlib.sha256(raw).hexdigest()==PIN
    for at,data in PINS.items():assert raw[at-BIAS:at-BIAS+len(bytes.fromhex(data))]==bytes.fromhex(data),hex(at)
    assert struct.unpack_from('<I',raw,0x83b1dc-BIAS)[0]==0x20dbc0
    assert struct.unpack_from('<I',raw,0x83592c-BIAS)[0]==0x20bdec
    assert struct.unpack_from('<I',raw,0x834368-BIAS)[0]==0x20be78

class Menu:
    def __init__(self,raw,ram,overlay,patched):
        self.cpu=stock.setup(raw,ram,overlay);self.calls=[];self.patched=patched
        if patched:
            self.cpu.mem_map(0x850000,0x1000);self.cpu.mem_write(0x850000,INCREMENT+RESTORE)
            self.cpu.mem_write(0x83b224,bl(0x83b224,0x850001))
            self.cpu.mem_write(0x83b24e,bl(0x83b24e,0x850001+len(INCREMENT)))
            self.cpu.mem_write(0x83b2a6,bytes.fromhex('0121'))
        self.cpu.hook_add(UC_HOOK_CODE,self.hook)
    def ret(self,value=0):self.cpu.reg_write(UC_ARM_REG_R0,value);self.cpu.reg_write(UC_ARM_REG_PC,self.cpu.reg_read(UC_ARM_REG_LR))
    def hook(self,c,address,size,ignored):
        if address==0x1000:c.emu_stop()
        elif address in (0x828cce,0x8358b4):self.ret(0)
        elif address==0x8279f2:self.ret(123456)
        elif address==0x838aca:
            self.calls.append([c.reg_read(r) for r in (UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_R2)]);self.ret()
        elif address<0x40000:raise AssertionError('Unexpected ROM call '+hex(address))
    def run(self,current,saved,cause):
        self.calls=[];self.cpu.mem_write(0x20dbb4,bytes(48))
        self.cpu.mem_write(0x20dbc1,bytes([current]));self.cpu.mem_write(0x20dbb9,bytes([saved]))
        self.cpu.reg_write(UC_ARM_REG_R0,cause);self.cpu.reg_write(UC_ARM_REG_SP,0x203000);self.cpu.reg_write(UC_ARM_REG_LR,0x1001)
        before=[0xa5000000+i for i in range(8)]
        for r,v in zip(SAVED,before):self.cpu.reg_write(r,v)
        self.cpu.mem_write(0x202d00,b'\x5a'*32)
        self.cpu.emu_start(0x83b1a9,0x1000,count=1000)
        assert self.cpu.reg_read(UC_ARM_REG_PC)==0x1000
        assert self.cpu.reg_read(UC_ARM_REG_SP)==0x203000 and [self.cpu.reg_read(r) for r in SAVED]==before
        assert bytes(self.cpu.mem_read(0x202d00,32))==b'\x5a'*32
        result=bytes(self.cpu.mem_read(0x20dbb4,48))
        assert self.calls==[[0x0f,result[13],0]]
        return result

def compare(raw,ram,overlay):
    original=Menu(raw,ram,overlay,False);candidate=Menu(raw,ram,overlay,True);count=0
    for current in range(256):
        a=original.run(current,0x55,0x11);b=candidate.run(current,0x55,0x11)
        expected=bytearray(a)
        if current==2:expected[13]=expected[5]=5
        assert b==expected,(current,a.hex(),b.hex());count+=1
    for current in (1,3,12):
        for saved in range(256):
            a=original.run(current,saved,0x0f);b=candidate.run(current,saved,0x0f)
            expected=bytearray(a)
            if saved==3:expected[13]=expected[5]=5
            assert b==expected,(current,saved,a.hex(),b.hex());count+=1
    for current in (0,6):
        for saved in (0,1,2,3,4,5,6,7,12,255):
            assert original.run(current,saved,0x0f)==candidate.run(current,saved,0x0f);count+=1
    page=1;cycle=[page]
    for _ in range(6):page=candidate.run(page,page,0x11)[13];cycle.append(page)
    assert cycle==[1,2,5,1,2,5,1]
    assert candidate.run(12,3,0x11)[13]==12
    assert candidate.run(3,3,0x11)[13]==5 and candidate.run(1,4,0x0f)[13]==5
    return {'original_candidate_comparisons':count,'cycle':cycle,'page12_tap_preserved':True,'stale_current3_and_saved3_or4_handled':True,'callee_saved_sp_redzones_preserved':True}

def main():
    association=identity();raw=stock.ORIGINAL.read_bytes();qualify(raw);stock.validate(raw);ram,overlay,_=stock.initialize(raw)
    decoder=Cs(CS_ARCH_ARM,CS_MODE_THUMB|CS_MODE_MCLASS)
    for start,data in ((0x850000,INCREMENT),(0x85000c,RESTORE)):
        ins=list(decoder.disasm(data,start));assert sum(i.size for i in ins)==len(data)
        assert all(i.size==2 and i.mnemonic!='bl' for i in ins) and ins[-1].mnemonic=='bx'
    result=compare(raw,ram,overlay)
    for at in (0x83b224,0x83b24e,0x83afe6):
        bad=bytearray(raw);bad[at-BIAS]^=1
        try:qualify(bad)
        except AssertionError:pass
        else:raise AssertionError('Changed original accepted')
    assert hashlib.sha256(stock.ORIGINAL.read_bytes()).hexdigest()==PIN
    report={'original_sha256':PIN,'script_sha256':hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
      'heart_page':3,'heart_page_identity_qualified':True,'heart_identity_proof':association,
      'static_mapping':{'renderer_entry':'0x83afe6','current_page':'0x20dbc1','saved_page':'0x20dbb9','measurement_page':'0x20dbb6',
        'page3_start_stop_mask':1,'page7_start_stop_mask':32,'page3_getter':'0x83590c','page7_getter':'0x834158',
        'page3_frame_prefix':[3,2],'page7_frame_prefix':[3,0],'menu_event':'83b218->838aca->827128(0,0x3cb)',
        'shared_consumer838a58_handles_cause0f':False},
      'expected_original_bytes':{hex(a):b for a,b in PINS.items()},'behavior':result,
      'emulator_only_proposal':{'increment_bl_site':'0x83b224','restore_bl_site':'0x83b24e','cold_default_site':'0x83b2a6',
        'increment_helper':INCREMENT.hex(),'restore_helper':RESTORE.hex(),'total_helper_bytes':len(INCREMENT)+len(RESTORE),'cold_default_replacement':'0121'},
      'original_corruption_rejections':3,'substitutions':['eligibility and mode-query returns0','uptime value123456','shared menu event publication records arguments'],
      'production_patch_created':False,'heart_measurement_removed':False,'hardware_tested':False,'flash_ready':False}
    (HERE/'menu-checks.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps({'menu_comparisons':result['original_candidate_comparisons'],'cycle':result['cycle'],'helper_bytes':26,'heart_page_identity_qualified':True,'flash_ready':False}))
if __name__=='__main__':main()
