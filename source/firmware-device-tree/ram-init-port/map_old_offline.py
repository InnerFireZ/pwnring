#!/usr/bin/env python3
"""Map old RT11CR globals offline; no proposed patch or firmware output."""
import hashlib
import json
from pathlib import Path
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_MODE_MCLASS, UC_HOOK_CODE
from unicorn.arm_const import UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_SP
from check_ram_init import runtime_layout
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
ORIGINAL = ROOT/'firmware/original/RT11CR_1.00.09_260424.bin'
SHA256 = '3f27c47d5ab829ad768e4f4dcfb2aa5153f36dcbb1e3defd721520920ce5a3fb'


def main():
    raw = ORIGINAL.read_bytes()
    assert hashlib.sha256(raw).hexdigest() == SHA256
    cpu = Uc(UC_ARCH_ARM, UC_MODE_THUMB | UC_MODE_MCLASS)
    cpu.mem_map(0, 0x40000);cpu.mem_map(0x820000, 0x30000);cpu.mem_map(0x200000, 0x20000)
    cpu.mem_write(0x200000, b'\xa5'*0x20000);cpu.mem_write(0x826400, raw[0x450:])
    events, layout = [], []
    def hook(emu, address, size, ignored):
        if address == 0x1000:
            emu.emu_stop();return
        r0, r1, r2 = [emu.reg_read(r) for r in (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2)]
        if address == 0x4a78:
            layout.append((r0, r1, r2));emu.emu_stop();return
        if address >= 0x40000:return
        if address == 0x3f848:
            assert 0x200000 <= r0 <= r0+r2 <= 0x220000
            if r2:
                assert 0x826400 <= r1 <= r1+r2 <= 0x825fb0+len(raw)
                emu.mem_write(r0, bytes(emu.mem_read(r1, r2)))
            events.append({'kind': 'copy', 'destination': r0, 'source': r1, 'bytes': r2})
        elif address == 0x3f914:
            assert 0x200000 <= r0 <= r0+r1 <= 0x220000
            if r1:emu.mem_write(r0, bytes(r1))
            events.append({'kind': 'zero', 'destination': r0, 'bytes': r1})
        elif address == 0x3f7a8:
            assert r2 == 8
            emu.reg_write(UC_ARM_REG_R0, 0 if bytes(emu.mem_read(r0, r2)) == bytes(emu.mem_read(r1, r2)) else 1)
        else:raise AssertionError('Unexpected old ROM call '+hex(address))
        emu.reg_write(UC_ARM_REG_PC, emu.reg_read(UC_ARM_REG_LR))
    cpu.hook_add(UC_HOOK_CODE, hook)
    def call(address, argument=0, returned=True):
        for register, value in [(UC_ARM_REG_SP,0x203000),(UC_ARM_REG_LR,0x1001),(UC_ARM_REG_R0,argument),(UC_ARM_REG_R1,0),(UC_ARM_REG_R2,0)]:cpu.reg_write(register,value)
        cpu.emu_start(address|1,0x1000,count=10000)
        assert cpu.reg_read(UC_ARM_REG_PC) == (0x1000 if returned else 0x4a78)
    call(0x826450);call(0x826470);call(0x8269e4,0)
    assert events[0] == {'kind':'copy','destination':0x207c00,'source':0x847eb8,'bytes':0x8b0}
    assert events[1] == {'kind':'copy','destination':0x2084b0,'source':0x848768,'bytes':0x518}
    assert events[2] == {'kind':'zero','destination':0x2089c8,'bytes':0x5ed8}
    overlay = [event for event in events[3:] if event['kind']=='copy' and event['bytes']]
    assert overlay[0]['destination'] == 0x20e8a0 and overlay[0]['bytes'] == 200
    end = overlay[0]['destination']+overlay[0]['bytes']
    for index in (1,2,0):call(0x8269e4,index)
    before = len(events);globals_before=bytes(cpu.mem_read(0x207c00,28672))
    call(0x8269e4,0);assert len(events)==before
    assert bytes(cpu.mem_read(0x207c00,28672))==globals_before
    call(0x826684,returned=False);assert layout == [(28672,29696,0)]
    global_end=0x207c00+layout[0][0];state=(end+8+15)&~15
    assert bytes(cpu.mem_read(global_end,256)) == b'\xa5'*256
    assert hashlib.sha256(ORIGINAL.read_bytes()).hexdigest() == SHA256
    current_runtime = runtime_layout()
    if current_runtime:
        assert current_runtime['runtime_state_bytes'] > global_end-state
    report={'old_target_offline_only':True,'original_sha256_before_and_after':SHA256,'original_mode':oct(ORIGINAL.stat().st_mode&0o777),
            'source_sha256':hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),'actual_init_events':events,'observed_ram_layout_arguments':layout[0],
            'global_start':'0x207c00','global_end':hex(global_end),'stock_bss':['0x2089c8','0x20e8a0'],
            'boot_once':['0x20e8a0',hex(end)],'unused_global_tail_bytes':global_end-end,
            'hypothetical_aligned_state_after_eight_byte_anchor':hex(state),'maximum_state_bytes':global_end-state,
            'legacy_runtime_bytes':2056,'legacy_runtime_fits':2056<=global_end-state,
            'current_runtime_state_bytes':current_runtime['runtime_state_bytes'] if current_runtime else None,
            'current_runtime_object_sha256':current_runtime['object_sha256'] if current_runtime else None,
            'current_runtime_fits':False if current_runtime else None,
            'new_r11c_state_address_20e040_is_inside_old_bss':0x2089c8<=0x20e040<0x20e8a0,
            'stock_owned_callback_slot_do_not_use':'0x209e84','heap_or_separately_reviewed_layout_required':True,
            'callback_slot_provenance':'Parent stock-registration evidence; registration is not executed in this optional old map',
            'modeled_rom':['memcpy@0x3f848','zero@0x3f914','memcmp@0x3f7a8'],
            'ram_layout_api_executed':False,'hardware_tested':False,'firmware_images_created':False,'flash_ready':False}
    (HERE/'old-offline-ram-map.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps({k:v for k,v in report.items() if k!='actual_init_events'},indent=2))


if __name__ == '__main__':main()
