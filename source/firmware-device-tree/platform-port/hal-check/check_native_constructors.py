#!/usr/bin/env python3
"""Captured CONNECT2/AUTH5/update3 wire schemas; no original-event freshness claim."""
import json
import struct

from check_native_producer import HERE, REGS, setup, run, returned, word


def execute(entry, subtype, args, native_handle):
    cpu,pages=setup()
    cpu.mem_write(0x207455,b'\0')
    word(cpu,0x207768,0x202101)
    cpu.mem_write(0x207781,b'\1')
    word(cpu,0x207784,0x202400)
    cpu.mem_write(0x202400,b'\1')
    cpu.mem_write(0x202414,struct.pack('<H',native_handle))
    observed=[]

    def special(emu,address):
        if address!=0x202100:
            return False
        callback,union_pointer=[emu.reg_read(r) for r in REGS[:2]]
        msg_pointer=struct.unpack('<I',bytes(emu.mem_read(union_pointer,4)))[0]
        message=bytes(emu.mem_read(msg_pointer,8))
        assert callback==0xb0
        assert message==struct.pack('<HHBBH',0,subtype,args[0]&255,args[1]&255,args[2]&65535)
        observed.append(message)
        returned(emu,0);return True

    run(cpu,pages,entry,args,special)
    assert len(observed)==1
    return observed[0]


def main():
    checks=[]
    for entry,subtype,name in [(0x816094,5,'authentication'),(0x8160d4,3,'parameter_update'),(0x816114,2,'connection')]:
        for args in [[0,1,0],[3,2,0x3456],[0x103,0x102,0x12345]]:
            message=execute(entry,subtype,args,0x1234)
            checks.append({'entry':hex(entry),'subtype':subtype,'name':name,
                           'arguments':args,'message':message.hex(),'passed':True})
    # Counterexample to the proposed proof, not an observed controller bug:
    # identical already-computed AUTH5 arguments serialize identically even
    # when the current native record now belongs to a different handle.
    old=execute(0x816094,5,[0,1,0],0x1111)
    new=execute(0x816094,5,[0,1,0],0x2222)
    assert old==new
    report={'checks':checks,'passed':True,
            'schema':'8 little-endian bytes: type:u16=0, subtype:u16, conn_id:u8, state_or_status:u8, cause_or_status:u16.',
            'constructors_validate_source_instance':False,
            'context_independence_fixture':{'different_current_handles':['0x1111','0x2222'],'same_auth_arguments':[0,1,0],'identical_serialized_message':old.hex(),'passed':True,'limits':'Synthetic model demonstrates constructor+copy does not bind source arguments to a connection instance. It does not establish that the real native callers permit this stale-event interleaving.'},
            'ordering':'Constructors independently copy their register arguments and call81622c; they perform no peer/handle lookup, generation capture, ordering check or connection-state validation.',
            'producer_thread_verified':False,'source_event_freshness_verified':False,
            'hardware_bindings_enabled':False,'flash_ready':False}
    (HERE/'native-constructor-checks.json').write_text(json.dumps(report,indent=2)+'\n')
    print('9 exact constructor schemas and synthetic context-independence counterexample PASS; native source ordering remains unproven')


if __name__=='__main__':
    main()
