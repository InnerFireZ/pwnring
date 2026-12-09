#!/usr/bin/env python3
"""Verify/extract only the final fixed v13 trace; no device access."""
import copy, hashlib, json, sys
from pathlib import Path
HERE=Path(__file__).resolve().parent
PREFIX='thirteenth'
SPECS=[(0x826400,256),(0x4b00,256),(0x2016ac,4),(0x81d314,256),(0x81dd18,256)]
PINS=['3984f4d81bdbd3db58faa9ad343ed1edf3a8167da7c8620124a0317de8effb8e','b2a8d71414d2d39bb9b8016741f0d92ef66a085fc2c5d9a16c6ebbf1c89514f4','da0629b215962589ece4b48c83846656e91971d4124fd7db26e18c09f98337e4']
IDENTITY=('XX:XX:XX:XX:XX:XX','RT11C_V1.0','RT11C_1.00.12_250610')
OPS=[(0,'hardware'),(0,'firmware'),(1,'uart_cccd_existing'),(2,'uart_subscribe')]+[(3,'fixed_code_read')]*10+[(2,'uart_restore')]
def request(address,size):
    packet=b'\xc0'+address.to_bytes(4,'big')+size.to_bytes(4,'big')+bytes(6)
    return (packet+bytes([sum(packet)&255])).hex()
def verify(rows):
    starts=[i for i,r in enumerate(rows) if r['event']=='session_start']; assert starts
    rows=rows[starts[-1]:]
    assert tuple(rows[0][k] for k in ['address','expectedHardware','expectedFirmware'])==IDENTITY
    assert rows[-1]['event']=='session_end'
    allowed={'session_start','session_end','bond_state','connection','services','identity_verified','operation_start','operation_result','uart_att_ack'}
    assert all(r['event'] in allowed and (r['event']=='bond_state' or r['status']==0) for r in rows)
    assert sum(r['event']=='identity_verified' for r in rows)==1
    phases=[[r for r in rows if r['event']==event] for event in ['operation_start','operation_result']]
    for phase in phases:
        assert [r['opId'] for r in phase]==list(range(1,len(OPS)+1))
        assert [(r['kind'],r['label']) for r in phase]==OPS
    results=phases[1]
    assert tuple(bytes.fromhex(r['value']).replace(b'\0',b'').decode('ascii') for r in results[:2])==IDENTITY[1:]
    assert results[2]['value'] in ['0000','0100']
    acks=[r for r in rows if r['event']=='uart_att_ack']; assert [r['opId'] for r in acks]==list(range(5,len(OPS)))
    expected=[request(a,n) for a,n in SPECS for _ in range(2)]
    for phase in phases+[acks]: assert [r['request'] for r in phase if r['kind']==3]==expected
    samples={}
    for i,(address,size) in enumerate(SPECS):
        pair=[bytes.fromhex(results[4+2*i+j]['value']) for j in range(2)]
        assert pair[0]==pair[1] and len(pair[0])==size
        if i<3: assert hashlib.sha256(pair[0]).hexdigest()==PINS[i]
        samples[address]=pair[0]
    assert int.from_bytes(samples[0x4b00][12:16],'little')==0x2016ac
    assert int.from_bytes(samples[0x2016ac],'little')==0x81b8a9
    return samples,results[2]['value']
def self_check(rows):
    rows=rows[max(i for i,r in enumerate(rows) if r['event']=='session_start'):]
    verify(rows); verify(rows+rows)
    mutations=[rows[:-1],rows[:-2]+rows[-1:]]
    for event,op,field,value in [('session_start',None,'address','wrong'),('operation_result',15,'status',1),('operation_result',11,'value','00'*256),('operation_result',9,'value','00'*4),('operation_result',5,'request',request(0x826400,255))]:
        changed=copy.deepcopy(rows)
        next(r for r in changed if r['event']==event and (op is None or r.get('opId')==op))[field]=value
        mutations.append(changed)
    for changed in mutations:
        try: verify(changed)
        except (AssertionError,KeyError,ValueError): continue
        raise AssertionError('Corrupt session accepted')
    print(f'PASS: valid/appended capture; {len(mutations)} corrupt/incomplete sessions rejected')
def main():
    raw=(HERE/f'{PREFIX}-live-trace.jsonl').read_bytes()
    rows=[json.loads(line) for line in raw.splitlines() if line.strip()]
    if sys.argv[1:]==['--self-test']: self_check(rows); return
    assert not sys.argv[1:]
    samples,cccd=verify(rows)
    outputs={HERE/f'{PREFIX}-{a:08x}.sample':b for a,b in samples.items()}
    assert all(not p.exists() or p.read_bytes()==b for p,b in outputs.items()),'Existing evidence differs'
    report={'trace_sha256':hashlib.sha256(raw).hexdigest(),'address':IDENTITY[0],'hardware':IDENTITY[1],'firmware':IDENTITY[2],'operation_count':len(OPS),'all_operations_successful':True,'original_uart_cccd':cccd,'uart_restore_acknowledged':True,'uart_restore_independently_read_back':False,'samples':[{'address':hex(a),'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest(),'repeats_match':True} for a,b in samples.items()],'firmware_written':False,'flash_ready':False}
    for p,b in outputs.items(): p.write_bytes(b)
    path=HERE/f'{PREFIX}-live-read-checks.json'
    if path.exists(): assert json.loads(path.read_text()).get('trace_sha256',report['trace_sha256'])==report['trace_sha256']
    path.write_text(json.dumps(report,indent=2)+'\n')
    print(f'PASS:{len(OPS)} operations,{len(SPECS)*2} fixed reads, pinned identity/anchors, restore ACK0')
if __name__=='__main__': main()
