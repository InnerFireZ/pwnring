#!/usr/bin/env python3
"""Captured complete output functions with synthetic records; no keys or radio."""
import json
import struct

from check_native_producer import (HERE, REGS, setup, run, returned, word)


def resolver_checks():
    checks=[]
    for name, rpa, first, second, flags, type_byte, success in [
        ('first_match',True,True,False,8,0,True),
        ('fallback_match',True,False,True,8,1,True),
        ('not_rpa',False,True,True,8,1,False),
        ('not_found',True,False,False,8,1,False),
        ('identity_not_valid',True,True,False,0,1,False),
        ('unvalidated_type_copied',True,True,False,8,255,True),
    ]:
        cpu,pages=setup()
        input_=b'\xaa\xbb\xcc\xdd\xee'+bytes([0x40 if rpa else 0xc0])
        identity=b'\x01\x02\x03\x04\x05\xc0'
        cpu.mem_write(0x202100,input_)
        cpu.mem_write(0x202402,bytes([flags]))
        cpu.mem_write(0x202410,identity+bytes([type_byte]))
        cpu.mem_write(0x202300,b'\x55'*32)
        cpu.mem_write(0x202320,b'\xff'*12)
        lookups=[]

        def special(emu,address):
            if address in [0x81e89c,0x81e780]:
                assert [emu.reg_read(r) for r in REGS[:2]]==[0x202100,1]
                lookups.append(address)
                found=first if address==0x81e89c else second
                returned(emu,0x202400 if found else 0);return True
            if address==0x5dde:  # Logging formatter, synthetic identity only.
                returned(emu,0);return True
            return False

        result=run(cpu,pages,0x8200a4,[0x202100,0x202308,0x202324],special)
        assert result==int(success)
        assert bytes(cpu.mem_read(0x202100,6))==input_
        assert bytes(cpu.mem_read(0x202300,32))==(b'\x55'*8+identity+b'\x55'*18 if success else b'\x55'*32)
        assert bytes(cpu.mem_read(0x202320,12))==(b'\xff'*4+bytes([type_byte])+b'\xff'*7 if success else b'\xff'*12)
        checks.append({'name':name,'success':success,'type':type_byte,
                       'type_output_write_bytes':1 if success else 0,'passed':True})
    return checks


def level_checks():
    checks=[]
    for name,active,lookup,property_found,level in [
        ('no_link',False,False,False,0),('no_record',True,False,False,0),
        ('no_property',True,True,False,0),
    ]+[(f'level_{x}',True,True,True,x) for x in [0,4,5,7,8]]:
        cpu,pages=setup()
        cpu.mem_write(0x207781,b'\x01')
        word(cpu,0x207784,0x202400)
        cpu.mem_write(0x202400,bytes([int(active)]))
        cpu.mem_write(0x20240c,b'\x01\x01\x02\x03\x04\x05\xc0')
        cpu.mem_write(0x202300,b'\xff'*12)
        skipped_log=[]

        def special(emu,address):
            if address==0x81e89c:
                returned(emu,0x202500 if lookup else 0);return True
            if address==0x81f164:
                obj,kind,out=[emu.reg_read(r) for r in REGS[:3]]
                assert obj==0x202500 and kind==0x11
                # Only a synthetic strength byte is supplied. No key material.
                if property_found:emu.mem_write(out+27,bytes([level]))
                returned(emu,int(property_found));return True
            if address==0x81d998:
                # Two logging literals just beyond the captured page are
                # unread. Skip only that log argument/setup/call block.
                skipped_log.append(address)
                emu.reg_write(REGS[0],0)
                from unicorn.arm_const import UC_ARM_REG_PC
                emu.reg_write(UC_ARM_REG_PC,0x81d9a1);return True
            return False

        result=run(cpu,pages,0x81d934,[0,0x202304],special)
        success=active and lookup and property_found
        assert result==(0 if success else 3)
        expected=b'\xff'*4+bytes([level if success else 0])+b'\xff'*7
        assert bytes(cpu.mem_read(0x202300,12))==expected
        assert bool(skipped_log)==success
        checks.append({'name':name,'success':success,'status':result,
                       'output_write_bytes':1,'initializes_output_on_failure':True,
                       'log_block_only_skipped':bool(skipped_log),'passed':True})
    return checks


def main():
    checks=resolver_checks()+level_checks()
    report={'checks':checks,'passed':True,
            'proof':'Captured resolver including return paths and stored-level output stores. All identity and property records are synthetic. No actual bond/key data is read.',
            'resolver':'One byte type output; invalid identity type values are copied without validation. Guarded adapter must validate0/1.',
            'stored_level':'One byte output initialized0 even on failure, then one byte copied on success. Status0 or3. The feature-flag-zero lookup branch is modeled; privacy branch dependencies remain unbound.',
            'limits':['Stored-level logger block81d998..81d99f skipped because its two literals are outside capture.','Object lookups/property getter/memcpy/logger are substituted.','Stored strength is not current encryption or freshness proof.'],
            'hardware_bindings_enabled':False,'actual_bond_or_key_reads':False,'flash_ready':False}
    (HERE/'native-security-output-checks.json').write_text(json.dumps(report,indent=2)+'\n')
    print(f'{len(checks)} native security output cases PASS; actual outputs are byte-wide')


if __name__=='__main__':
    main()
