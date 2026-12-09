#!/usr/bin/env python3
"""Captured app-task GAP receive/dispatch ownership and startup request paths."""
import json
import struct

from check_native_producer import HERE,REGS,setup,run,returned,word


def startup_checks():
    checks=[]
    for ready,queue_ok,registered in [(0,0,0),(1,0,0),(1,0,1),(1,1,0),(1,1,1)]:
        cpu,pages=setup();actions=[]

        def special(emu,address):
            if address==0x810ed0:
                actions.append('ready_check');returned(emu,ready);return True
            if address==0x12de0:
                out,count,width=[emu.reg_read(r) for r in REGS[:3]]
                assert (out,count,width)==(0x207730,32,4)
                actions.append('create_internal_pointer_queue')
                if queue_ok:word(emu,out,0x33333333)
                returned(emu,queue_ok);return True
            if address==0x813afc:
                assert emu.reg_read(REGS[0])==0x815a4d
                actions.append('register_callback815a4d');returned(emu,registered);return True
            return False

        result=run(cpu,pages,0x816404,[0x11111111,0x22222222,32],special)
        assert result==(registered if ready else 0)
        if ready:
            assert actions==['ready_check','create_internal_pointer_queue','register_callback815a4d']
            assert bytes(cpu.mem_read(0x207860,8))==struct.pack('<II',0x11111111,0x22222222)
            assert bytes(cpu.mem_read(0x207734,4))==struct.pack('<I',0x11111111)
        else:assert actions==['ready_check']
        checks.append({'name':'startup','ready':ready,'queue_create_result':queue_ok,
                       'registration_result':registered,'api_result':result,'actions':actions,
                       'queue_creation_result_not_checked':bool(ready),'passed':True})
    return checks


def dispatch_checks():
    checks=[]
    for event,received,extension,consumed,extension_release,native_release in [
        (2,1,0,0,1,1),(3,1,0,0,1,1),(1,0,0,0,1,1),
        (1,1,0,0,1,0),(1,1,0,0,1,1),
        (1,1,1,1,0,1),(1,1,1,1,1,0),(1,1,1,0,0,1),
    ]:
        cpu,pages=setup();actions=[]
        word(cpu,0x207730,0x33333333)
        word(cpu,0x20772c,0x202101 if extension else 0)

        def special(emu,address):
            if address==0x12f32:
                queue,out,wait=[emu.reg_read(r) for r in REGS[:3]]
                assert queue==0x33333333 and wait==0
                actions.append('receive_pointer')
                if received:word(emu,out,0x202500)
                returned(emu,received);return True
            if address==0x202100:
                msg,release_out=[emu.reg_read(r) for r in REGS[:2]]
                assert msg==0x202500 and bytes(emu.mem_read(release_out,1))==b'\x01'
                actions.append('extension_callback')
                emu.mem_write(release_out,bytes([extension_release]))
                returned(emu,consumed);return True
            if address in [0x815b6a,0x81f298,0x810e48]:
                assert emu.reg_read(REGS[0])==0x202500
                actions.append({0x815b6a:'common_handler',0x81f298:'second_handler',0x810e48:'release_source_buffer'}[address])
                returned(emu,native_release if address==0x81f298 else 0);return True
            return False

        run(cpu,pages,0x815db0,[event],special)
        expected=[]
        if event==1:
            expected=['receive_pointer']
            if received:
                if extension:expected+=['extension_callback']
                if extension and consumed:release=extension_release
                else:expected+=['common_handler','second_handler'];release=native_release
                if release:expected+=['release_source_buffer']
        assert actions==expected
        checks.append({'name':'dispatch','event':event,'source_received':received,
                       'extension_present':extension,'extension_consumed':consumed,
                       'actions':actions,'passed':True})
    return checks


def main():
    checks=startup_checks()+dispatch_checks()
    report={'checks':checks,'passed':True,
            'startup':'816404 registers actual callback815a4d. Internal4-byte queue handle207730; event handle207734; optional extension callback20772c. All are stock-owned.',
            'ownership':'815db0 handles event1, pops one source pointer, allows the extension callback to consume it/control release; otherwise calls815b6a then81f298 synchronously and releases through810e48 only when requested.',
            'completion_limit':'Startup ignores queue-create result and returns the registration function result. A true API result is not proof of source queue allocation or fresh ready/authentication completion.',
            'substitutions':['ready_check810ed0','queue_create12de0','register813afc','receive12f32','extension202100','handlers815b6a/81f298','release810e48'],
            'global_producer_thread_proven':False,'source_instance_freshness_proven':False,
            'hardware_bindings_enabled':False,'flash_ready':False}
    (HERE/'native-gap-dispatch-checks.json').write_text(json.dumps(report,indent=2)+'\n')
    print(f'{len(checks)} captured GAP startup/dispatch cases PASS; source callback and ownership chain identified')


if __name__=='__main__':main()
