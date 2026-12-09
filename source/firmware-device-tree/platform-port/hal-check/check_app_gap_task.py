#!/usr/bin/env python3
"""Prove the actual stock task creation and non-IO GAP dispatch edge offline."""
import json
import struct
import sys
from pathlib import Path

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from check_stock_ports import ORIGINAL,setup,initialize,validate,call,returned,REGS
from unicorn import UC_HOOK_CODE
from unicorn.arm_const import UC_ARM_REG_SP,UC_ARM_REG_PC

HERE=Path(__file__).resolve().parent


def main():
    raw=ORIGINAL.read_bytes();validate(raw);ram,overlay,_=initialize(raw)
    checks=[]
    for event in [1,2,3]:
        cpu=setup(raw,ram,overlay)
        cpu.mem_write(cpu.reg_read(UC_ARM_REG_SP)+4,bytes([event]))
        calls=[]

        def hook(emu,address,size,unused):
            if address in [0x826860,0x826862]:
                emu.emu_stop();return
            if address==0x4926:
                selector,arg=[emu.reg_read(r) for r in REGS[:2]]
                assert selector==0x107 and arg==event
                calls.append(selector);returned(emu);return
            assert address>=0x40000,f'Unexpected ROM call{address:#x}'

        cpu.hook_add(UC_HOOK_CODE,hook)
        cpu.emu_start(0x826855,0x826862,count=1000)
        assert calls==([] if event==2 else [0x107])
        checks.append({'event':event,'selector107_calls':len(calls),'passed':True})
    cpu=setup(raw,ram,overlay);created=[]

    def creation(emu,address,size,unused):
        if address==0x1000:
            emu.emu_stop();return
        if address==0x13468:
            args=[emu.reg_read(r) for r in REGS]
            assert args[2]==0x826805 and args[3]==0
            stack=struct.unpack('<II',bytes(emu.mem_read(emu.reg_read(UC_ARM_REG_SP),8)))
            assert stack==(1024,2)
            created.append({'entry':hex(args[2]),'stack_size':stack[0],'priority':stack[1]})
            returned(emu);return
        assert address>=0x40000,f'Unexpected ROM call{address:#x}'

    cpu.hook_add(UC_HOOK_CODE,creation);call(cpu,0x82687e)
    assert len(created)==1
    report={'checks':checks,'task_creation':created,'passed':True,
            'actual_path':'Stock task826804 is created with entry826805. Its non-IO event branch82685c calls83bea0, which invokes selector107. Current measured controller dispatcher routes107 to815db0.',
            'limits':'This proves the application task edge, not that815db0 reaches all state constructors or that no other producer contexts exist. RTOS task creation and SystemCall execution are substituted.',
            'global_producer_thread_proven':False,'flash_ready':False}
    (HERE/'app-gap-task-checks.json').write_text(json.dumps(report,indent=2)+'\n')
    print('Actual stock task creation and three event-routing cases PASS; global producer thread remains unproven')


if __name__=='__main__':main()
