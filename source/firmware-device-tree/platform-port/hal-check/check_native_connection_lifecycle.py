#!/usr/bin/env python3
"""Execute native allocate/connect/AUTH/disconnect/reuse on one synthetic unit."""
import json,struct
from unicorn.arm_const import UC_ARM_REG_LR,UC_ARM_REG_SP
from check_native_producer import HERE,REGS,setup,run,returned,word

def main():
    cpu,pages=setup();pages += [(0x81dd18,512),(0x81d9bc,512),(0x81f784,768)]
    cpu.mem_write(0x207781,b'\x01');word(cpu,0x207784,0x202400);word(cpu,0x207768,0x202101)
    observed=[];actions=[];phase='';peer=b''
    def special(emu,address):
        if address==0x814460:
            assert emu.reg_read(REGS[0])==0x202500;returned(emu,1);return True
        if address==0x202100:
            kind,wrapper=[emu.reg_read(r) for r in REGS[:2]];p=struct.unpack('<I',bytes(emu.mem_read(wrapper,4)))[0];data=bytes(emu.mem_read(p,8));assert kind==0xb0
            typ,sub,conn,state,cause=struct.unpack('<HHBBH',data)
            assert typ==0 and conn==0
            if sub==2:
                native=bytes(emu.mem_read(0x202400,56));assert native[0]==1 and native[13:19]==peer
                if state==2:assert native[1]==2
                if state==1:assert native[1]==0
                if state==0:assert native[1]==2
            observed.append({'phase':phase,'subtype':sub,'state':state,'cause':cause,'event':data.hex()});returned(emu,0);return True
        if address==0x81326e:
            assert [emu.reg_read(r) for r in REGS[:2]]==[0x1234,1];actions.append('accept');returned(emu,1);return True
        if address==0x813478:
            assert emu.reg_read(REGS[0])==0x1234 and bytes(emu.mem_read(0x202400,56))==bytes(56)
            actions.append('disconnect_ack_after_clear');returned(emu,1);return True
        if address==0x3f918:
            target,size=[emu.reg_read(r) for r in REGS[:2]];assert (target,size)==(0x202400,56)
            assert observed[-1]['subtype']==2 and observed[-1]['state']==0
            emu.mem_write(target,bytes(size));actions.append('zero56');returned(emu);return True
        return False
    def dispatch(command,payload):
        source=struct.pack('<HH',len(payload)+4,command)+payload;cpu.mem_write(0x202500,source)
        cpu.reg_write(UC_ARM_REG_LR,0x1001);run(cpu,pages,0x81f298,[0x202500],special)
        assert cpu.reg_read(UC_ARM_REG_SP)==0x203000
    old_auth=None
    for peer in [b'PEERA1',b'PEERB2']:
        phase=peer.decode()+':connecting';payload=bytearray(32);payload[:6]=peer;payload[6]=1;struct.pack_into('<H',payload,8,0x1234)
        dispatch(0x12a,bytes(payload));record=bytes(cpu.mem_read(0x202400,56));assert record[0]==1 and record[1]==0 and record[3]==0 and record[44]==255
        phase=peer.decode()+':connected';payload=bytearray(32);struct.pack_into('<HHH',payload,0,0,0x1234,96);payload[8:14]=b'LOCAL1';payload[14]=1;payload[15:21]=peer;struct.pack_into('<HHH',payload,22,24,0,200)
        dispatch(0x12c,bytes(payload));assert bytes(cpu.mem_read(0x202401,1))==b'\x02'
        phase=peer.decode()+':auth_started';payload=bytearray(24);payload[:6]=peer;payload[6]=1;payload[7]=3;struct.pack_into('<H',payload,16,0x1234)
        dispatch(8,bytes(payload))
        phase=peer.decode()+':auth_complete';payload[7]=4;dispatch(8,bytes(payload))
        if old_auth is None:old_auth=bytes(payload)
        else:
            phase='synthetic_old_peer_source_after_reuse';dispatch(8,old_auth)
            assert observed[-1]['subtype']==5 and observed[-1]['state']==1 and observed[-1]['cause']==0
        phase=peer.decode()+':disconnected';dispatch(0x12f,struct.pack('<HHH',0x1234,0x216,0))
        assert bytes(cpu.mem_read(0x202400,56))==bytes(56)
    core=[(x['subtype'],x['state'],x['cause']) for x in observed if not x['phase'].startswith('synthetic')]
    assert core==[(2,1,0),(2,2,0),(5,0,0),(5,1,0),(2,0,0x216)]*2
    assert actions==['accept','zero56','disconnect_ack_after_clear']*2
    report={'passed':True,'native_lifecycle':observed,'native_actions':actions,
        'actual_native':'top source dispatcher81f298, connection dispatcher81f81c, allocator81f620, source12a pending81f96c, source12c connected81f8ac, AUTH8 source81d9bc, source12f->81fa38->81f700, cleanup81fbcc, constructors and directB0 emitter',
        'allocation':'Reuses an existing nonzero record with the same16bit handle without resetting it. Otherwise selects zero-flag slot, sets handle/flag1/id/state0/byte44ff; no generation token.',
        'disconnect_order':'Actual source12f native81f700 emits CONNECT0 while old record state2/peer/handle remain, then actual81fbcc zeroes all56bytes after callback (ROM memset modeled).',
        'synthetic_reuse_result':'After complete real-native disconnect/clear/reallocation for peerB on the same handle, manually dispatching retained peerA AUTH source yields successful AUTH5 for currentconn0. This is a synthetic ordering counterexample, not proof the real producer queues that interleaving.',
        'source73_correction':'Actual source73 handler81fb74 is D0 report callback, not disconnect. Real qualified disconnect is source12f (and successful12e) through81f700.',
        'substitutions':['all RAM and input source packets synthetic','B0 callback/logger/ROM copy+zero','controller acceptance81326e/disconnect ACK813478','preceding vendor/L2CAP source handler814460'],
        'source_instance_freshness_proven':False,'hardware_tested':False,'firmware_image_created':False,'flash_ready':False}
    (HERE/'native-connection-lifecycle-checks.json').write_text(json.dumps(report,indent=2)+'\n');print('PASS: native allocate->CONNECT1->CONNECT2->AUTH->DISCONNECT0->clear->same-handle reuse')
if __name__=='__main__':main()
