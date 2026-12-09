#!/usr/bin/env python3
"""Exact stock17 OTA admission bounds, executed offline without flash operations."""
from pathlib import Path
import hashlib,importlib.util,json,struct
from unicorn import UC_HOOK_CODE
from unicorn.arm_const import UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_R4,UC_ARM_REG_R5,UC_ARM_REG_R6,UC_ARM_REG_R7,UC_ARM_REG_SP,UC_ARM_REG_PC,UC_ARM_REG_LR

HERE=Path(__file__).resolve().parent
BASE=HERE.parent
PIN='2d0f480efde36a17bdd1896020fff2a4f2b3105da72077b1d0b9664a29aaf1c2'
spec=importlib.util.spec_from_file_location('r11c_layout_stock',BASE/'platform-port/check_stock_ports.py')
stock=importlib.util.module_from_spec(spec);spec.loader.exec_module(stock)

def main():
    raw=stock.ORIGINAL.read_bytes();assert hashlib.sha256(raw).hexdigest()==PIN
    stock.validate(raw);ram,boot,_=stock.initialize(raw)
    word=lambda a:struct.unpack_from('<I',raw,a-0x825fb0)[0]
    assert word(0x82e820)==0x21851 and word(0x82e824)==0x84e000
    context=word(0x82e800)-0x18
    cases=[]
    for kind in (1,4):
        for size in (0,0x27ff,0x2800,len(raw),0x2404f,0x24050,0x24051,0xffffffff):
            cases.append((kind,size,9,0x2800<=size<=0x24050))
    cases.extend([(1,len(raw),8,False),(1,len(raw),10,False),(2,len(raw),9,False)])
    results=[]
    for kind,size,length,accepted in cases:
        cpu=stock.setup(raw,ram,boot);info=bytes([kind])+struct.pack('<IHH',size,0x1357,0x2468)
        cpu.mem_write(0x202000,info);source=bytes(cpu.mem_read(0x201ffc,17))
        cpu.mem_write(context,bytes([0xa5])*24);cpu.mem_write(context+0x14,struct.pack('<I',0x202101))
        before=bytes(cpu.mem_read(context-4,32));seen=[]
        saved=[UC_ARM_REG_R4,UC_ARM_REG_R5,UC_ARM_REG_R6,UC_ARM_REG_R7]
        for i,reg in enumerate(saved):cpu.reg_write(reg,0x12340000+i)
        def hook(c,address,count,user):
            if address==0x202100:
                seen.append([c.reg_read(UC_ARM_REG_R0),c.reg_read(UC_ARM_REG_R1)])
                c.reg_write(UC_ARM_REG_R0,0xdeadbeef);c.reg_write(UC_ARM_REG_PC,c.reg_read(UC_ARM_REG_LR))
            elif address<0x40000 and address!=0x1000:raise AssertionError('Unexpected ROM '+hex(address))
        cpu.hook_add(UC_HOOK_CODE,hook);stock.call(cpu,0x82e552,0x202000,length)
        assert cpu.reg_read(UC_ARM_REG_R0)==int(not accepted)
        assert seen==[[2,0 if accepted else (1 if length!=9 else 2)]]
        assert bytes(cpu.mem_read(0x201ffc,17))==source
        assert cpu.reg_read(UC_ARM_REG_SP)==0x203000
        assert [cpu.reg_read(reg) for reg in saved]==[0x12340000+i for i in range(4)]
        after=bytes(cpu.mem_read(context-4,32))
        assert after[:4]==before[:4] and after[28:]==before[28:]
        if accepted:
            assert bytes(cpu.mem_read(context,2))==bytes([kind,2])
            assert bytes(cpu.mem_read(context+2,14))==struct.pack('<HHHII',0x1357,0x2468,0,size,0)
        else:assert after==before
        results.append({'kind':kind,'package_bytes':size,'info_length':length,'accepted':accepted,'passed':True})
    assert hashlib.sha256(stock.ORIGINAL.read_bytes()).hexdigest()==PIN
    report={'source_sha256':hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),'stock_sha256':PIN,
            'native_entry':'0x82e552','range_literal_address':'0x82e820','range_literal':'0x21851',
            'unsigned_test':'(uint32_t)(package_bytes-0x2800)<0x21851',
            'minimum_package_bytes':0x2800,'maximum_package_bytes':0x24050,
            'wrapper_bytes_removed_before_staging':0x50,'staging_literal_address':'0x82e824',
            'staging_start':'0x84e000','maximum_staged_bytes':0x24000,'maximum_staging_end':'0x872000',
            'application_base_from_stock_header':hex(word(0x826028)),
            'application_ceiling_if_full_admitted_payload_is_copied':'0x84a000',
            'ceiling_status':'Exact stock17 OTA admission proved; boot destination/copy bound requires the actual loader contract.',
            'cases':results,'substitutions':['ACK callback202100 captures arguments and returns arbitrary value'],
            'no_flash_writer_executed':True,'no_image_generated':True,'hardware_tested':False,'flash_ready':False}
    (HERE/'ota-bounds-checks.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps({'cases':len(results),'passed':True,'native_maximum_package_bytes':0x24050,'firmware_written':False}))

if __name__=='__main__':main()
