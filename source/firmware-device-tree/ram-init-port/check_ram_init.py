#!/usr/bin/env python3
"""Actual stock ARM initialization; one emulator-only BSS dataword change, no OTA."""
import argparse
from datetime import datetime, timezone
import hashlib
import io
import json
from pathlib import Path
import struct
from elftools.elf.elffile import ELFFile
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_MCLASS
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_MODE_MCLASS, UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE
from unicorn.arm_const import UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_SP

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
ORIGINAL = ROOT/'firmware/original/R11C_1304/RT11C_1.00.17_251215.bin'
SHA256 = '2d0f480efde36a17bdd1896020fff2a4f2b3105da72077b1d0b9664a29aaf1c2'
BIAS = 0x825fb0
GLOBAL_START, GLOBAL_END = 0x207c00, 0x20ec00
BSS_START, BSS_END = 0x208754, 0x20df68
BOOT_START, ANCHOR, STATE = 0x20df68, 0x20e030, 0x20e040
LENGTH_WORD, STOCK_LENGTH = 0x826730, 0x5814
PROPOSED_LENGTH = GLOBAL_END-BSS_START
UART_SLOT, UART_CALLBACK = 0x209c10, 0x82d065


def validate(raw):
    if hashlib.sha256(raw).hexdigest() != SHA256:
        raise ValueError('Unrecognized stock17 base')
    assert len(raw) == 135708
    assert struct.unpack_from('<II', raw, LENGTH_WORD-BIAS) == (STOCK_LENGTH, BSS_START)


def runtime_layout():
    path = HERE.parent/'runtime-port/layout-m0.o'
    if not path.exists():
        return None
    values = {}
    data = path.read_bytes()
    with io.BytesIO(data) as source:
        elf = ELFFile(source)
        assert elf.elfclass == 32 and elf.header['e_machine'] == 'EM_ARM'
        for symbol in elf.get_section_by_name('.symtab').iter_symbols():
            if symbol.name in ('runtime_state_bytes', 'runtime_anchor_bytes', 'runtime_event_bytes', 'runtime_state_alignment'):
                section = elf.get_section(symbol['st_shndx'])
                values[symbol.name] = struct.unpack_from('<I', section.data(), symbol['st_value']-section['sh_addr'])[0]
    assert len(values) == 4
    size, alignment = values['runtime_state_bytes'], values['runtime_state_alignment']
    assert 0 < size <= GLOBAL_END-STATE and alignment > 0 and STATE % alignment == 0
    assert 0 < values['runtime_anchor_bytes'] <= STATE-ANCHOR
    return {'object': str(path.relative_to(ROOT)), 'object_sha256': hashlib.sha256(data).hexdigest(),
            **values, 'state_end': hex(STATE+size), 'remaining_before_external_queue_or_ports': GLOBAL_END-STATE-size,
            'note': 'ELF ABI constants verified; runtime code and producer queue are not executed by this fixture'}


class Fixture:
    def __init__(self, raw, proposed, fill):
        validate(raw)
        self.raw, self.proposed = raw, proposed
        self.cpu = Uc(UC_ARCH_ARM, UC_MODE_THUMB | UC_MODE_MCLASS)
        self.cpu.mem_map(0, 0x40000)
        self.cpu.mem_map(0x820000, 0x30000)
        self.cpu.mem_map(0x200000, 0x20000)
        self.cpu.mem_write(0x200000, (fill*((0x20000+len(fill)-1)//len(fill)))[:0x20000])
        self.cpu.mem_write(0x826400, raw[0x450:])
        if proposed:
            self.cpu.mem_write(LENGTH_WORD, struct.pack('<I', PROPOSED_LENGTH))
        self.events, self.calls, self.literal_reads = [], [], []
        self.private_guard = False
        self.cpu.hook_add(UC_HOOK_CODE, self.code)
        self.cpu.hook_add(UC_HOOK_MEM_READ, self.read_hook)
        self.cpu.hook_add(UC_HOOK_MEM_WRITE, self.write_hook)

    def read(self, address, count):
        return bytes(self.cpu.mem_read(address, count))

    def read_hook(self, cpu, access, address, size, value, ignored):
        if address == LENGTH_WORD:
            assert size == 4
            self.literal_reads.append(struct.unpack('<I', self.read(address, size))[0])

    def check_write(self, address, count):
        assert 0x200000 <= address <= address+count <= 0x220000
        if self.private_guard and count:
            assert address+count <= ANCHOR or address >= GLOBAL_END, 'Stock write overlaps private candidate tail'

    def write_hook(self, cpu, access, address, size, value, ignored):
        self.check_write(address, size)

    def code(self, cpu, address, size, ignored):
        if address == 0x1000:
            cpu.emu_stop()
            return
        if address == 0x83c008:
            pointer = cpu.reg_read(UC_ARM_REG_R0)
            assert 0x202000 <= pointer < 0x203000
            cpu.mem_write(pointer, b'\x01')
            cpu.reg_write(UC_ARM_REG_R0, 1)
            cpu.reg_write(UC_ARM_REG_PC, cpu.reg_read(UC_ARM_REG_LR))
            self.events.append({'kind': 'modeled_server_register'})
            return
        if address >= 0x40000:
            return
        dest, source, count = [cpu.reg_read(r) for r in (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2)]
        if address == 0x3f848:
            assert count <= len(self.raw)
            assert (count == 0 and dest == 0x216000) or GLOBAL_START <= dest <= dest+count <= GLOBAL_END
            if count:
                assert 0x826400 <= source <= source+count <= BIAS+len(self.raw)
                self.check_write(dest, count)
                cpu.mem_write(dest, self.read(source, count))
            self.events.append({'kind': 'copy', 'destination': hex(dest), 'source': hex(source), 'bytes': count})
        elif address == 0x3f914:
            assert (source == 0 and dest == 0x216000) or GLOBAL_START <= dest <= dest+source <= GLOBAL_END
            if source:
                self.check_write(dest, source)
                cpu.mem_write(dest, bytes(source))
            self.events.append({'kind': 'zero', 'destination': hex(dest), 'bytes': source})
        elif address == 0x3f7a8:
            assert count == 8
            cpu.reg_write(UC_ARM_REG_R0, 0 if self.read(dest, count) == self.read(source, count) else 1)
        else:
            raise AssertionError('Unexpected ROM call '+hex(address))
        cpu.reg_write(UC_ARM_REG_PC, cpu.reg_read(UC_ARM_REG_LR))

    def call(self, address, argument=0):
        self.cpu.reg_write(UC_ARM_REG_SP, 0x203000)
        self.cpu.reg_write(UC_ARM_REG_LR, 0x1001)
        self.cpu.reg_write(UC_ARM_REG_R0, argument)
        self.cpu.reg_write(UC_ARM_REG_R1, 0)
        self.cpu.reg_write(UC_ARM_REG_R2, 0)
        self.cpu.emu_start(address | 1, 0x1000, count=10000)
        assert self.cpu.reg_read(UC_ARM_REG_PC) == 0x1000, 'Call exceeded instruction budget'
        self.calls.append({'address': hex(address), 'argument': hex(argument)})


def compare(raw, fill):
    baseline, proposed = Fixture(raw, False, fill), Fixture(raw, True, fill)
    redzone = proposed.read(GLOBAL_END, 256)
    lower_redzone = proposed.read(GLOBAL_START-32, 32)
    for fixture in (baseline, proposed):
        fixture.call(0x826450)
        assert fixture.literal_reads == [PROPOSED_LENGTH if fixture.proposed else STOCK_LENGTH]
        assert fixture.read(BSS_START, BSS_END-BSS_START) == bytes(BSS_END-BSS_START)
        fixture.call(0x826470)
    assert baseline.read(GLOBAL_START, BSS_END-GLOBAL_START) == proposed.read(GLOBAL_START, BSS_END-GLOBAL_START)
    assert proposed.read(ANCHOR, GLOBAL_END-ANCHOR) == bytes(GLOBAL_END-ANCHOR)
    assert baseline.read(ANCHOR, GLOBAL_END-ANCHOR) != bytes(GLOBAL_END-ANCHOR)
    for fixture in (baseline, proposed):
        fixture.call(0x8269e4, 0)
        before = fixture.read(UART_SLOT-4, 12)
        fixture.call(0x82dc78, UART_CALLBACK)
        after = fixture.read(UART_SLOT-4, 12)
        assert before[:4] == after[:4] and before[8:] == after[8:]
    assert baseline.read(GLOBAL_START, ANCHOR-GLOBAL_START) == proposed.read(GLOBAL_START, ANCHOR-GLOBAL_START)
    # Opaque cookie/pointer and full-capacity state pattern; not a valid runtime ABI instance.
    private = bytearray((index*73+19)&255 for index in range(GLOBAL_END-ANCHOR))
    struct.pack_into('<II', private, 0, 0x54455354, STATE)
    proposed.cpu.mem_write(ANCHOR, bytes(private))
    proposed.private_guard = True
    overlay_checks = []
    previous = 0
    for index in (1, 2, 0, 0, 3, 0xffffffff):
        before = len(proposed.events)
        globals_before = proposed.read(GLOBAL_START, GLOBAL_END-GLOBAL_START)
        baseline.call(0x8269e4, index)
        proposed.call(0x8269e4, index)
        writes = len(proposed.events)-before
        if index == previous or index >= 3:
            assert writes == 0, 'Idempotent/invalid overlay performed a copy or zero'
            assert proposed.read(GLOBAL_START, GLOBAL_END-GLOBAL_START) == globals_before
        if index == 0:
            assert proposed.read(BOOT_START, ANCHOR-BOOT_START) == raw[0x847104-BIAS:0x8471cc-BIAS]
        assert proposed.read(ANCHOR, len(private)) == bytes(private)
        assert proposed.read(UART_SLOT, 4) == struct.pack('<I', UART_CALLBACK)
        assert baseline.read(GLOBAL_START, ANCHOR-GLOBAL_START) == proposed.read(GLOBAL_START, ANCHOR-GLOBAL_START)
        assert proposed.read(GLOBAL_END, len(redzone)) == redzone
        overlay_checks.append({'overlay': hex(index), 'copy_or_zero_operations': writes, 'private_tail_preserved': True})
        if index < 3:
            previous = index
    before = proposed.read(UART_SLOT-4, 12)
    baseline.call(0x82dc78, UART_CALLBACK)
    proposed.call(0x82dc78, UART_CALLBACK)
    assert proposed.read(UART_SLOT-4, 12) == before
    assert proposed.read(ANCHOR, len(private)) == bytes(private)
    assert baseline.read(GLOBAL_START, ANCHOR-GLOBAL_START) == proposed.read(GLOBAL_START, ANCHOR-GLOBAL_START)
    assert proposed.read(GLOBAL_END, len(redzone)) == redzone
    assert baseline.read(GLOBAL_END, len(redzone)) == redzone
    assert proposed.read(GLOBAL_START-32, 32) == baseline.read(GLOBAL_START-32, 32) == lower_redzone
    expected = bytearray(raw[0x450:])
    struct.pack_into('<I', expected, LENGTH_WORD-0x826400, PROPOSED_LENGTH)
    assert proposed.read(0x826400, len(expected)) == bytes(expected)
    assert baseline.read(0x826400, len(expected)) == raw[0x450:]
    return {'fill_sha256': hashlib.sha256(fill).hexdigest(), 'baseline_tail_uncleared': True,
            'proposed_tail_zeroed': True, 'all_stock_initialized_bytes_equal': True,
            'private_pattern_bytes': len(private), 'state_pattern_bytes': GLOBAL_END-STATE,
            'overlays': overlay_checks, 'stock_uart_callback_and_neighbors_preserved': True,
            'global_and_heap_redzones_preserved': True, 'proposed_calls': proposed.calls,
            'initialization_events': proposed.events[:10]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--self-test', action='store_true', help='Run without saving the JSON receipt')
    args = parser.parse_args()
    raw = ORIGINAL.read_bytes()
    validate(raw)
    checks = [compare(raw, fill) for fill in (b'\xa5', b'\x5a', bytes(range(256)))]
    bad_length = Fixture(raw, True, b'\xa5')
    bad_length.cpu.mem_write(LENGTH_WORD, struct.pack('<I', PROPOSED_LENGTH+1))
    try:
        bad_length.call(0x826450)
    except AssertionError:
        pass
    else:
        raise AssertionError('Fixture failed to detect a one-byte heap overrun control')
    for at in (0, LENGTH_WORD-BIAS, 0x450, len(raw)-1):
        corrupt = bytearray(raw);corrupt[at] ^= 1
        try:
            validate(corrupt)
        except ValueError:
            pass
        else:
            raise AssertionError('Modified original accepted')
    assert hashlib.sha256(ORIGINAL.read_bytes()).hexdigest() == SHA256
    instructions = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
    loads = [{'address': hex(i.address), 'bytes': i.bytes.hex(), 'instruction': i.mnemonic+' '+i.op_str}
             for i in instructions.disasm(raw[0x826466-BIAS:0x82646e-BIAS], 0x826466)]
    report = {'checked_at_utc': datetime.now(timezone.utc).isoformat(), 'original': str(ORIGINAL.relative_to(ROOT)),
              'original_sha256_before_and_after': SHA256, 'original_mode': oct(ORIGINAL.stat().st_mode & 0o777),
              'source_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
              'experiment': 'One uint32 dataword changed in Unicorn flash memory only; no modified image file exists',
              'patch': {'virtual_address': hex(LENGTH_WORD), 'file_offset': hex(LENGTH_WORD-BIAS),
                        'original_value': hex(STOCK_LENGTH), 'proposed_value': hex(PROPOSED_LENGTH), 'instructions': loads},
              'layout': {'globals': [hex(GLOBAL_START), hex(GLOBAL_END)],
                         'stock_bss': [hex(BSS_START), hex(BSS_END)], 'boot_once': [hex(BOOT_START), hex(ANCHOR)],
                         'candidate_anchor': hex(ANCHOR), 'anchor_fixture_bytes': 8, 'candidate_state': hex(STATE),
                         'candidate_state_capacity': GLOBAL_END-STATE, 'newly_zeroed_bytes': PROPOSED_LENGTH-STOCK_LENGTH},
              'modeled_rom': ['memcpy@0x3f848', 'zero@0x3f914', 'memcmp@0x3f7a8'],
              'modeled_stack': ['server_register@0x83c008 succeeds; actual UART wrapper executes'],
              'compiled_runtime_layout': runtime_layout(),
              'checks': checks, 'harness_detected_artificial_heap_overrun_control': True,
              'all_passed': True, 'candidate_ownership_fully_proven': False,
              'integrated_runtime_abi_tested': False, 'irq_or_full_boot_tested': False, 'hardware_tested': False,
              'firmware_images_created': False, 'flash_ready': False}
    if not args.self_test:
        (HERE/'ram-init-checks.json').write_text(json.dumps(report, indent=2)+'\n')
    print(json.dumps({key: value for key, value in report.items() if key != 'checks'}, indent=2))


if __name__ == '__main__':
    main()
