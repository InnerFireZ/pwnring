#!/usr/bin/env python3
"""Actual native AUTH source, handle lookup, constructor and B0 delivery; synthetic RAM."""
import json,struct
from check_native_producer import HERE,REGS,setup,run,returned,word

def check(command,state,cause,record_flag=1,record_handle=0x1234,peer=b'AAAAAA'):
    cpu,pages=setup()
    assert (0x81dd18,256) in pages and (0x81de18,256) in pages
    assert (0x81d9bc,256) in pages and (0x81dabc,256) in pages
    pages += [(0x81dd18,512),(0x81d9bc,512)]
    source=bytearray(32);struct.pack_into('<HH',source,0,32,command)
    if command==8:
        source[11]=state;struct.pack_into('<H',source,16,cause);struct.pack_into('<H',source,20,0x1234)
    else:struct.pack_into('<HHH',source,4,0x1234,0,cause)
    cpu.mem_write(0x202500,bytes(source));cpu.mem_write(0x207781,b'\x01');word(cpu,0x207784,0x202400)
    cpu.mem_write(0x202400,bytes([record_flag,0,0,0,0xa5,0])+bytes(50))
    cpu.mem_write(0x20240d,peer);cpu.mem_write(0x202414,struct.pack('<H',record_handle))
    cpu.mem_write(0x207455,b'\0');word(cpu,0x207768,0x202101)
    events=[]
    def special(emu,address):
        if address!=0x202100:return False
        kind,wrapper=[emu.reg_read(r) for r in REGS[:2]]
        pointer=struct.unpack('<I',bytes(emu.mem_read(wrapper,4)))[0]
        data=bytes(emu.mem_read(pointer,8));assert kind==0xb0
        if command==8 and state==3:assert bytes(emu.mem_read(0x202404,1))==b'\0'
        events.append(data.hex());returned(emu,0);return True
    run(cpu,pages,0x81dd18,[0x202500],special)
    eligible=bool(record_flag) and record_handle==0x1234
    emitted=eligible and (command==8 or cause in [0x5e6,0x5e3,0x5ef,0x5e7])
    output_cause=(cause or 0x5ed) if command==8 and state==5 else (cause if command==0x124 else 0)
    if emitted:assert events==[struct.pack('<HHBBH',0,5,0,0 if state==3 and command==8 else 1,output_cause).hex()]
    else:assert not events
    expected=bytearray(source)
    if command==8 and state==5 and eligible and cause==0:struct.pack_into('<H',expected,16,0x5ed)
    assert bytes(cpu.mem_read(0x202500,32))==bytes(expected)
    return {'source_command':hex(command),'source_state':state,'source_cause':hex(cause),'record_nonzero_flag':record_flag,'record_handle':hex(record_handle),'record_peer':peer.hex(),'auth_events':events,'passed':True}

def main():
    checks=[check(8,3,0),check(8,4,0),check(8,5,0),check(8,5,0x123),
            check(8,4,0,0),check(8,4,0,1,0x5678),check(8,4,0,2)]
    checks += [check(0x124,0,cause) for cause in [0x5e6,0x5e3,0x5ef,0x5e7,0]]
    checks += [check(0x124,0,0x5e6,0)]
    reused=[check(8,4,0,peer=peer) for peer in [b'AAAAAA',b'BBBBBB']]
    assert reused[0]['auth_events']==reused[1]['auth_events']
    report={'checks':checks,'passed':True,'actual_chain':'source8/124:81dd18->81d9bc/81dde4->actual81f784->816094->81622c->B0 callback',
        'handle_lookup':'Actual81f784 loops count207781/table207784/stride0x38; accepts nonzero record+0 and matching u16 record+0x14, returns record pointer. No peer/generation check.',
        'started_order':'Source8/state3 clears record+4 before AUTH5 STARTED0 callback.',
        'completion':'Source8/state4 emits COMPLETE1/cause0; state5 emits COMPLETE1/source cause and replaces zero cause with5ed. Source124 recognized errors emit COMPLETE1/nonzero cause.',
        'synthetic_handle_reuse_counterexample':reused,
        'counterexample_limit':'Same old source bytes plus a same-handle record with changed peer emit identical AUTH success bytes. This demonstrates absent generation/peer validation in these instructions, not observed live stale-event delivery.',
        'substitutions':['synthetic RAM and callback202100','ROM logger5aa8'],'captured_not_substituted':['source dispatcher','AUTH source bodies','source handle lookup81f784','AUTH constructor','B0 emitter'],
        'source_handle_lookup_precedes_auth_event':True,'native_validator_body_qualified':True,'source_instance_freshness_proven':False,'hardware_tested':False,'firmware_image_created':False,'flash_ready':False}
    (HERE/'native-auth-source-checks.json').write_text(json.dumps(report,indent=2)+'\n')
    print('PASS: actual AUTH source/validator/start+completion chain; no native peer/epoch validation')
if __name__=='__main__':main()
