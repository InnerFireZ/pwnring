#!/usr/bin/env python3
"""Native original-source-pointer callback and common registration/vendor paths."""
import json
import struct

from check_native_producer import HERE,REGS,setup,run,returned,word


def source_checks():
    checks=[]
    for queued,wakeup in [(0,0),(1,0),(1,1)]:
        cpu,pages=setup();actions=[]
        word(cpu,0x207730,0x33333333);word(cpu,0x207734,0x11111111)
        # Intentionally unmapped: this callback transports the original pointer
        # without parsing or recomputing its data.
        original=0x60000000

        def special(emu,address):
            if address==0x12ed6:
                queue,data,wait=[emu.reg_read(r) for r in REGS[:3]]
                assert wait==0
                if queue==0x33333333:
                    assert struct.unpack('<I',bytes(emu.mem_read(data,4)))[0]==original
                    actions.append('queue_original_pointer');returned(emu,queued)
                else:
                    assert queue==0x11111111 and bytes(emu.mem_read(data,1))==b'\x01'
                    actions.append('queue_event1');returned(emu,wakeup)
                return True
            if address==0x810e48:
                assert emu.reg_read(REGS[0])==original
                actions.append('release_original');returned(emu,1);return True
            return False

        run(cpu,pages,0x815a4c,[original],special)
        expected=['queue_original_pointer','queue_event1'] if queued else ['queue_original_pointer','release_original']
        assert actions==expected
        checks.append({'name':'source_callback','queued':queued,'wakeup':wakeup,'actions':actions,
                       'source_data_not_dereferenced':True,'passed':True})
    return checks


def common_checks():
    checks=[]
    for command,cause in [(0,0),(5,0),(5,1),(14,0),(15,0)]:
        cpu,pages=setup();actions=[]
        cpu.mem_write(0x202500,bytes(32))
        cpu.mem_write(0x202502,struct.pack('<H',command))
        address=b'\x01\x02\x03\x04\x05\x06'
        cpu.mem_write(0x202504,address+struct.pack('<H',cause))
        cpu.mem_write(0x207738,b'\x55'*6)

        def special(emu,entry):
            if entry==0x816350:
                actions.append('apply_stock_pairable_config');returned(emu,0);return True
            if entry in [0x815e68,0x815eb0]:
                assert emu.reg_read(REGS[0])==0x202504
                actions.append('vendor_response' if entry==0x815e68 else 'vendor_event')
                returned(emu);return True
            return False

        run(cpu,pages,0x815b6a,[0x202500],special)
        expected={0:[],5:['apply_stock_pairable_config'] if cause==0 else [],14:['vendor_response'],15:['vendor_event']}[command]
        assert actions==expected
        assert bytes(cpu.mem_read(0x207738,6))==(address if command==5 and cause==0 else b'\x55'*6)
        checks.append({'name':'common_source_handler','source_command':command,'cause':cause,
                       'actions':actions,'passed':True})
    return checks


def main():
    checks=source_checks()+common_checks()
    report={'checks':checks,'passed':True,
            'source_callback':'Registered815a4c submits original source pointer unchanged to207730 and event1 to207734. Pointer-queue failure releases the original; event-queue failure leaves the already queued pointer owned by the source queue.',
            'common_handler':'815b6a handles source command5 successful registration by copying six local-address bytes and invoking stock pairability application816350. Commands0e/0f go to vendor handlers. These are source-command values, not T_IO_MSG subtypes.',
            'substitutions':['queue_send12ed6','release810e48','logger5aa8','memcpy3f848','apply816350','vendor815e68/815eb0'],
            'proof_limit':'Source callback origin thread is unproven. Original native event data survives the queue, but instance/ordering validation in second handler81f298 is not yet established.',
            'live_controller_operations':False,'hardware_bindings_enabled':False,'flash_ready':False}
    (HERE/'native-source-callback-checks.json').write_text(json.dumps(report,indent=2)+'\n')
    print(f'{len(checks)} source-pointer/common-handler cases PASS; original instance validation remains unproven')


if __name__=='__main__':main()
