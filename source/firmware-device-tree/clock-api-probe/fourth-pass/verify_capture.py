#!/usr/bin/env python3
"""Check only the fixed clock diagnostic artifacts; no device operations."""
from pathlib import Path
import hashlib,json,re,struct
HERE=Path(__file__).resolve().parent

def main():
    plan=json.loads((HERE/'capture-plan.json').read_text())
    specs=[(int(a,16),n) for a,n in plan['ranges']]
    count=plan['expected_operations']
    rows=[json.loads(x) for x in (HERE/'live-trace.jsonl').read_text().splitlines()]
    done=[r for r in rows if r['event']=='operation_result']
    assert len(done)==count and [r['opId'] for r in done]==list(range(1,count+1)) and all(r['status']==0 for r in done)
    assert len([r for r in rows if r['event']=='session_start'])==len([r for r in rows if r['event']=='session_end'])==1
    session=next(r for r in rows if r['event']=='session_start')
    assert (session['address'],session['expectedHardware'],session['expectedFirmware'])==(plan['address'],plan['hardware'],plan['firmware'])
    assert any(r['event']=='identity_verified' and r['status']==0 for r in rows)
    assert not any(r['event'] in ('timeout','connect_error','operation_start_exception','permission_denied') for r in rows)
    assert bytes.fromhex(done[0]['value']).rstrip(b'\0')==plan['hardware'].encode()
    assert bytes.fromhex(done[1]['value']).rstrip(b'\0')==plan['firmware'].encode()
    assert [r['label'] for r in done]==['hardware','firmware','uart_cccd_existing','uart_subscribe']+['fixed_code_read']*(len(specs)*2)+['uart_restore']
    assert [r['kind'] for r in done]==[0,0,1,2]+[3]*(len(specs)*2)+[2] and done[2]['value'] in ('0000','0100')
    results=[]
    for i,(address,size) in enumerate(specs):
        pair=done[4+2*i:6+2*i];a,b=[bytes.fromhex(r['value']) for r in pair]
        assert a==b and len(a)==size
        for row in pair:
            p=bytes.fromhex(row['request'])
            assert len(p)==16 and p[0]==0xc0 and sum(p[:15])&255==p[15]
            assert int.from_bytes(p[1:5],'big')==address and int.from_bytes(p[5:9],'big')==size and p[9:15]==bytes(6)
        path=HERE/('clock-%08x.sample'%address)
        if path.exists():assert path.read_bytes()==a
        else:path.write_bytes(a)
        results.append({'address':hex(address),'bytes':size,'sha256':hashlib.sha256(a).hexdigest(),'repeats_match':True})
    anchor=re.search(r'private static final String ANCHOR = "([0-9a-f]+)"',(HERE/'ProbePlan.java').read_text()).group(1)
    assert (HERE/'clock-00826400.sample').read_bytes()==bytes.fromhex(anchor)
    assert struct.unpack_from('<I',(HERE/'clock-00004b00.sample').read_bytes(),12)[0]==0x2016ac
    assert struct.unpack('<I',(HERE/'clock-002016ac.sample').read_bytes())[0]==0x81b8a9
    build=json.loads((HERE/'build-report.json').read_text())
    assert hashlib.sha256((HERE/'pwnring-clock-api-probe.apk').read_bytes()).hexdigest()==build['sha256']
    for name,pin in build['source_sha256'].items():
        path=HERE/name if name!='Protocol.java' else Path('/home/bako/ring/android/src/com/bako/ringlab/Protocol.java')
        assert hashlib.sha256(path.read_bytes()).hexdigest()==pin
    assert 'active.value=originalCccd.clone()' in (HERE/'ProbeActivity.java').read_text()
    report={'clock_scope_only':True,'trace_sha256':hashlib.sha256((HERE/'live-trace.jsonl').read_bytes()).hexdigest(),'apk_sha256':build['sha256'],'operations':count,'all_operations_successful':True,'uart_restore_acknowledged':True,'original_uart_cccd':done[2]['value'],'address':plan['address'],'hardware':plan['hardware'],'firmware':plan['firmware'],'samples':results,'firmware_written':False}
    (HERE/'capture-checks.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps({'operations':count,'repeated_ranges':len(specs),'source_hashes_verified':True,'uart_restore_acknowledged':True,'firmware_written':False}))
if __name__=='__main__':main()
