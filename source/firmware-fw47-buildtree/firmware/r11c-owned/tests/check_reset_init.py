#!/usr/bin/env python3
"""Current ELF reset, RAM initialization and vector routing; no ROM/device execution."""
import argparse
import hashlib
import io
import json
import struct
from pathlib import Path

from elftools.elf.elffile import ELFFile
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_MODE_MCLASS, UC_HOOK_CODE
from unicorn.arm_const import (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2,
                              UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_SP,
                              UC_ARM_REG_PRIMASK)

APP = Path(__file__).resolve().parents[1]
STOP = 0x1ff000
REGS = (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2)


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


class Image:
    def __init__(self, report_path):
        self.report_path = report_path.resolve()
        report = json.loads(self.report_path.read_text())
        self.path = self.report_path.parent / 'current-owned.elf'
        assert report['all_sources_compiled']
        assert report['post_link_sources_and_headers_stable']
        assert report['strict_link_result']['returncode'] == 0
        assert not report['strict_link_audit']['unbound_symbols']
        assert sha(self.path) == report['strict_link_elf_sha256']
        for name, digest in report['inputs_sha256'].items():
            assert sha(Path(name)) == digest, ('stale input', name)
        self.elf = ELFFile(io.BytesIO(self.path.read_bytes()))
        self.sym = {s.name: int(s['st_value']) for s in self.elf.get_section_by_name('.symtab').iter_symbols() if s.name}
        self.flash = [(int(s['p_paddr']), s.data()) for s in self.elf.iter_segments()
                      if s['p_type'] == 'PT_LOAD' and s['p_filesz']]
        assert all(0x826000 <= a < a + len(b) <= 0x84a000 for a, b in self.flash)
        self.execute = [(int(s['sh_addr']), int(s['sh_addr'] + s['sh_size']))
                        for s in self.elf.iter_sections() if s['sh_flags'] & 4 and s['sh_size']]

    def value(self, name):
        return self.sym[name]

    def code(self, name):
        return self.value(name) & ~1

    def flash_bytes(self, address, length):
        for start, data in self.flash:
            if start <= address and address + length <= start + len(data):
                return data[address-start:address-start+length]
        raise AssertionError(('missing ELF load bytes', hex(address), length))


def case(image, seed, mask=0, hci=0, stack=1, upperstack=0x810401):
    cpu = Uc(UC_ARCH_ARM, UC_MODE_THUMB | UC_MODE_MCLASS)
    cpu.mem_map(0, 0x220000)
    cpu.mem_map(0x826000, 0x24000)
    cpu.mem_map(0x40001000, 0x1000)
    cpu.mem_map(0xe000e000, 0x1000)
    cpu.mem_write(0x200000, bytes([seed]) * 0x20000)
    for start, data in image.flash:
        cpu.mem_write(start, data)

    def word(address):
        return int.from_bytes(cpu.mem_read(address, 4), 'little')

    def put(address, value):
        cpu.mem_write(address, struct.pack('<I', value))

    # Public SDK OTP shadow stack_en bit, not a read of physical device memory.
    put(0x2002dc, (word(0x2002dc) & ~1) | stack)
    saved_slots = {n: word(image.value(n)) for n in ['app_pre_main', 'app_main', 'upperstack_entry']}
    ram_ranges = []
    for part in ['ro', 'rw']:
        length = image.value(f'__ram_dataon_{part}_length__')
        start = image.value(f'__ram_dataon_{part}_start__')
        expected = image.flash_bytes(image.value(f'__ram_{part}_load_ad__'), length)
        assert bytes(cpu.mem_read(start, length)) != expected, 'RAM must not be preloaded'
        ram_ranges.append((start, expected))
    calls = []
    gpio_reached = []
    stage = ['reset']
    hooks = {}
    for name in ['check_hci_mode_flag', 'get_image_entry_addr', 'update_ram_layout',
                 '__aeabi_memset', '__aeabi_memcpy', 'log_direct', 'log_buffer', 'trace_string']:
        if name in image.sym:
            hooks[image.code(name)] = name

    def code(u, address, size, unused):
        if address == STOP:
            u.emu_stop()
            return
        if stage[0] == 'gpio' and address == image.code('GPIO9_Handler'):
            gpio_reached.append(address)
            u.emu_stop()
            return
        name = hooks.get(address)
        if name:
            args = [u.reg_read(r) for r in REGS]
            calls.append({'stage': stage[0], 'name': name, 'args': args})
            if name == 'check_hci_mode_flag':
                u.reg_write(UC_ARM_REG_R0, hci)
            elif name == 'get_image_entry_addr':
                u.reg_write(UC_ARM_REG_R0, upperstack)
            elif name == 'update_ram_layout':
                assert args == [0x2000, 0xc400, 0]
            elif name == '__aeabi_memset':
                assert args == [image.value('__ram_dataon_zi_start__'),
                                image.value('__ram_dataon_zi_length__'), 0]
                u.mem_write(args[0], bytes(args[1]))
            elif name == '__aeabi_memcpy':
                assert any(args == [a, image.value(f'__ram_{part}_load_ad__'), len(b)]
                           for part, (a, b) in zip(['ro', 'rw'], ram_ranges))
                u.mem_write(args[0], bytes(u.mem_read(args[1], args[2])))
            else:
                u.reg_write(UC_ARM_REG_R0, 0)
            u.reg_write(UC_ARM_REG_PC, u.reg_read(UC_ARM_REG_LR))
            return
        assert any(a <= address < b for a, b in image.execute), ('unmodeled execution', hex(address))

    cpu.hook_add(UC_HOOK_CODE, code)
    initial_sp = 0x203800

    def call(name, label):
        stage[0] = label
        cpu.reg_write(UC_ARM_REG_SP, initial_sp)
        cpu.reg_write(UC_ARM_REG_LR, STOP | 1)
        cpu.emu_start(image.value(name) | 1, STOP, count=100000)
        assert cpu.reg_read(UC_ARM_REG_PC) == STOP, ('did not return', label)
        assert cpu.reg_read(UC_ARM_REG_SP) == initial_sp

    cpu.reg_write(UC_ARM_REG_PRIMASK, mask)
    call('Reset_Handler', 'reset')
    assert cpu.reg_read(UC_ARM_REG_PRIMASK) == mask
    row = dict(seed=seed, initial_primask=mask, hci=hci, stack_enabled=stack,
               upperstack_entry_model=hex(upperstack))
    if hci or not stack:
        assert len(calls) == 1 and calls[0]['name'] == 'check_hci_mode_flag'
        assert all(word(image.value(n)) == value for n, value in saved_slots.items())
        for start, expected in ram_ranges:
            assert bytes(cpu.mem_read(start, len(expected))) == bytes([seed]) * len(expected)
        row.update(outcome='APP bypass before C initialization', calls=calls)
        return row

    for start, expected in ram_ranges:
        assert bytes(cpu.mem_read(start, len(expected))) == expected
    bss_start, bss_size = (image.value('__ram_dataon_zi_start__'), image.value('__ram_dataon_zi_length__'))
    assert bytes(cpu.mem_read(bss_start, bss_size)) == bytes(bss_size)
    assert word(image.value('app_pre_main')) == image.value('pre_main')
    assert word(image.value('app_main')) == image.value('common_main')
    assert word(image.value('upperstack_entry')) == upperstack
    assert word(image.value('app_cb_wdg_reset')) == image.value('wdg_system_reset_app_cb')
    assert word(image.value('os_patch')) == 0

    # The SDK updates its RAM vector table later in pre_main. Seed modeled ROM
    # vectors: existing OS exception handlers must survive the application's weak defaults.
    vectors = [image.value('ROM_Default_Handler')] * 58
    vectors[0], vectors[1] = initial_sp, 0x1001
    for index in [11, 14, 15]:
        vectors[index] = 0x1101 + 4 * index
    cpu.mem_write(0x200000, struct.pack('<58I', *vectors))
    put(0xe000ed08, 0x200000)
    call('AppUpdateVectorTable', 'vectors')
    current = struct.unpack('<58I', cpu.mem_read(0x200000, 232))
    for index in [0, 1, 11, 14, 15]:
        assert current[index] == vectors[index], ('ROM/OS vector overwritten', index)
    assert current[16+29] == image.value('GPIO_Group1_Handler')
    put(0x40001040, 0)  # Public GPIO_TypeDef.INTSTATUS offset 0x40.
    call('GPIO_Group1_Handler', 'gpio-empty')
    assert not gpio_reached
    put(0x40001040, 1 << 9)
    stage[0] = 'gpio'
    cpu.reg_write(UC_ARM_REG_SP, initial_sp)
    cpu.reg_write(UC_ARM_REG_LR, STOP | 1)
    cpu.emu_start(current[16+29], STOP, count=1000)
    assert gpio_reached == [image.code('GPIO9_Handler')]
    row.update(outcome='Reset/C initialization/vector route verified under declared models',
               copied_RAM_bytes=sum(len(b) for _, b in ram_ranges), zeroed_BSS_bytes=bss_size,
               existing_OS_vectors_preserved=True, GPIO9_source_entry_reached=True,
               upperstack_availability_verified=False, calls=calls)
    if not upperstack:
        row['outcome'] = 'SDK publishes zero upperstack entry; subsequent boot remains unqualified'
    return row


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--report', type=Path, default=APP/'build-control-abi-review-v2/build-report.json')
    parser.add_argument('--output', type=Path, default=APP/'qualification/reset-init-checks.json')
    args = parser.parse_args()
    image = Image(args.report)
    cases = [case(image, seed, mask) for seed in [0xa5, 0x5a] for mask in [0, 1]]
    cases += [case(image, 0xa5, hci=1), case(image, 0xa5, stack=0),
              case(image, 0x5a, upperstack=0)]
    result = dict(passed=True, elf_sha256=sha(image.path), build_report_sha256=sha(image.report_path),
                  checker_sha256=sha(Path(__file__)), cases=cases, RAM_preloaded=False,
                  source_execution='Current linked Reset/SystemInit/target config/ram_init/memcpy/vector updater/GPIO group dispatcher',
                  models=['Public HCI query, upperstack lookup return, update_ram_layout, public AEABI memory helpers and logger',
                          'Initial ROM/OS vector values, OTP stack_en and GPIO INTSTATUS; no interrupt delivery'],
                  not_verified=['ROM boot caller/context, actual installed upperstack metadata/provisioning',
                                'pre_main/common_main other helpers, board startup, OS scheduling/radio/peripherals',
                                'Actual first hardware fault, recovery/rollback or hardware reliability'],
                  flash_ready=False, device_actions=0)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2)+'\n')
    print(json.dumps(dict(passed=True, cases=len(cases), elf_sha256=sha(image.path),
                          current_BSS_bytes=image.value('__ram_dataon_zi_length__'),
                          RAM_preloaded=False, ROM_executed=False, flash_ready=False)))


if __name__ == '__main__':
    main()
