#!/usr/bin/env python3
"""Current CONNECT source mutation/emission order; synthetic RAM, no device."""
import json,struct
from check_native_producer import HERE,REGS,setup,run,returned,word

def check(command,cause=0,record_flag=1,handle=0x1234):
    cpu,pages=setup();assert all((a,256) in pages for a in [0x81f784,0x81f884,0x81f984]);pages.append((0x81f784,768))
    cpu.mem_write(0x207781,b'\x01');word(cpu,0x207784,0x202400)
    record=bytearray(56);record[0]=record_flag;record[1]=1;struct.pack_into('<H',record,0x14,handle);record[13:19]=b'OLDPEE'
    cpu.mem_write(0x202400,bytes(record));word(cpu,0x207768,0x202101)
    source=bytearray(64);struct.pack_into('<HH',source,0,64,command)
    if command==0x12c:
        struct.pack_into('<HHH',source,4,cause,0x1234,96);source[11]=5;source[12:18]=b'LOCAL1';source[18]=1;source[19:25]=b'NEWPEE';struct.pack_into('<HHH',source,26,24,0,200);source[34]=2
    else:struct.pack_into('<H',source,12,0x1234)
    cpu.mem_write(0x202500,bytes(source));actions=[];events=[]
    def special(emu,address):
        if address==0x202100:
            kind,wrapper=[emu.reg_read(r) for r in REGS[:2]];pointer=struct.unpack('<I',bytes(emu.mem_read(wrapper,4)))[0];data=bytes(emu.mem_read(pointer,8));assert kind==0xb0
            if data[2:4]==b'\x02\x00':
                _,_,conn,state,why=struct.unpack('<HHBBH',data);assert conn==0
                if command==0x12c and cause==0:
                    assert state==2 and why==0 and bytes(emu.mem_read(0x202401,1))==b'\x02'
                    assert bytes(emu.mem_read(0x20240d,6))==b'NEWPEE' and bytes(emu.mem_read(0x20240c,1))==b'\x01'
                elif command==0x12c:
                    assert state==0 and why==cause and bytes(emu.mem_read(0x202400,1))==b'\x01'
                else:assert state==1 and why==0
                actions.append('CONNECT'+str(state));events.append(data.hex())
            returned(emu,0);return True
        if address==0x81fbcc:
            assert emu.reg_read(REGS[0])==0x202400;assert actions==['CONNECT0']
            actions.append('cleanup_after_callback');emu.mem_write(0x202400,b'\0');returned(emu);return True
        if address==0x81326e:
            assert [emu.reg_read(r) for r in REGS[:2]]==[0x1234,1];actions.append('accept_after_CONNECTING');returned(emu,1);return True
        return False
    run(cpu,pages,0x81f81c,[0x202500],special)
    if not record_flag or handle!=0x1234:assert not events and not actions
    elif command==0x12c:assert actions==(['CONNECT2'] if cause==0 else ['CONNECT0','cleanup_after_callback'])
    else:assert actions==['CONNECT1','accept_after_CONNECTING']
    return {'source_command':hex(command),'cause':hex(cause),'record_flag':record_flag,'record_handle':hex(handle),'events':events,'actions':actions,'passed':True}

def main():
    checks=[check(0x12c),check(0x12c,0x123),check(0x12c,record_flag=0),check(0x12c,handle=0x5678),check(0x12a)]
    report={'checks':checks,'passed':True,'actual_native':'source81f81c dispatcher, source12c81f8ac, source12a81f96c(existing-record path), actual81f784 handle lookup, CONNECT constructor816114 and directB0 emitter',
        'connected_order':'Source12c success writes handle/state2/peer/type/parameters to record before CONNECT2 callback.',
        'failed_connect_order':'Source12c failure emits CONNECT0 while the matching record is still populated, then calls cleanup81fbcc.',
        'connecting_order':'Source12a existing-record path emits CONNECT1 before acceptance81326e.',
        'substitutions':['synthetic RAM','callback202100/logger/memcpy','cleanup81fbcc','connection acceptance81326e'],
        'missing':'Allocator81f620, cleanup81fbcc and genuine source73 disconnect body remain uncaptured; producer epoch origin still unqualified.',
        'source_instance_freshness_proven':False,'hardware_tested':False,'firmware_image_created':False,'flash_ready':False}
    (HERE/'native-connection-source-checks.json').write_text(json.dumps(report,indent=2)+'\n');print('PASS: actual CONNECT source record-mutation/callback/cleanup-call order')
if __name__=='__main__':main()
