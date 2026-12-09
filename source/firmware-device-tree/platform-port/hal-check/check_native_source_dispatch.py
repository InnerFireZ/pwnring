#!/usr/bin/env python3
"""Route actual native source-command switch; all downstream handlers substituted."""
import json
import struct

from check_native_producer import HERE,REGS,setup,run,returned

HANDLERS={0x81ea54,0x81fcb0,0x81d314,0x82037c,0x81f81c,0x814460,0x81dd18,0x820e04,0x81e718}


def route(command,result=1):
    cpu,pages=setup();cpu.mem_write(0x202500,struct.pack('<HH',32,command)+bytes(28))
    seen=[]

    def special(emu,address):
        if address not in HANDLERS:return False
        assert emu.reg_read(REGS[0])==0x202500
        seen.append(hex(address));returned(emu,result);return True

    release=run(cpu,pages,0x81f298,[0x202500],special)
    return {'command':hex(command),'handlers':seen,'release_result':release}


def main():
    results=[route(c) for c in range(512)]+[route(0xffff)]
    groups={}
    for r in results:
        key=','.join(r['handlers']) or 'none'
        groups.setdefault(key,[]).append(r['command'])
        assert r['release_result']==1
    checked=[]
    for r in results:
        if any(h in ['0x820e04','0x814460'] for h in r['handlers']):
            zero=route(int(r['command'],16),0)
            forwarded=r['handlers'] in [['0x820e04'],['0x814460']]
            assert zero['handlers']==r['handlers'] and zero['release_result']==(0 if forwarded else 1)
            zero['handler_result_forwarded']=forwarded
            checked.append(zero)
    report={'entry':'0x81f298','cases':results,'groups':groups,'release_zero_cases':checked,'passed':True,
            'proof':'Actual captured command switch, actual current80e768 inline-table thunk, actual handler call addresses/order and release-result forwarding; downstream handler bodies are never executed.',
            'limits':'Numeric source commands are not T_IO_MSG subtypes. Handler roles and original-instance validation require the actual handler bodies.',
            'next_current_ranges':[{'address':'0x81d314','bytes':256,'purpose':'Current source branch candidate toward authentication state'}, {'address':'0x81dd18','bytes':256,'purpose':'Current source branch candidate toward connection state'}],
            'source_instance_freshness_proven':False,'hardware_bindings_enabled':False,'flash_ready':False}
    (HERE/'native-source-dispatch-checks.json').write_text(json.dumps(report,indent=2)+'\n')
    print(f'{len(results)} actual source-command routes plus {len(checked)} zero-release cases PASS')
    for key in ['0x81d314','0x81dd18']:
        print(key,groups.get(key,[]))


if __name__=='__main__':main()
