#!/usr/bin/env python3
"""Focused ordinary display fixture, using only the existing pinned component."""
import hashlib
import importlib.util
import json
from pathlib import Path
import struct
import subprocess
from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE
from unicorn.arm_const import UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_PC

HERE = Path(__file__).resolve().parent
PARENT = HERE.parent
SDK = Path('/tmp/orbit-r11c-sdk-reference/vendor/realtek/BEE3_SDK_V1.4.1/sdk')
spec = importlib.util.spec_from_file_location('display_existing_fixture', PARENT / 'check_native_transport.py')
fixture = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fixture)


def main():
    command = ['/usr/bin/clang', '--target=arm-none-eabi', '-mcpu=cortex-m0plus',
               '-mthumb', '-std=c11', '-fsyntax-only', '-Werror',
               '-I' + str(SDK / 'inc/platform'), '-I' + str(SDK / 'inc/peripheral'),
               str(HERE / 'uart_layout.c')]
    subprocess.run(command, check=True, capture_output=True, text=True)
    raw = fixture.ORIGINAL.read_bytes()
    assert hashlib.sha256(raw).hexdigest() == fixture.PIN
    ram, boot, _ = fixture.stock.initialize(raw)
    cases = []
    for label, tail_status, returned in [('fifo_empty_without_shift_empty', 0x20, True),
                                          ('shift_empty_without_fifo_flag', 0x40, False)]:
        cpu = fixture.stock.setup(raw, ram, boot)
        cpu.mem_map(0x40012000, 0x1000)
        frame = bytes([3, 1, 0, 6, 0x4f, 0x4f, 7, 0x32, 3, 21, 0, 0, 0, 0, 0, 0])
        cpu.mem_write(0x202000, frame)
        before = bytes(cpu.mem_read(0x201ffc, 24))
        guard = fixture.seed(cpu)
        polls, writes, read_addresses = [], [], set()

        def read(c, access, address, size, value, ignored):
            read_addresses.add(address)
            assert address == 0x40012014
            status = 0x20 if len(polls) < 2 else tail_status
            polls.append(status)
            c.mem_write(address, struct.pack('<I', status))

        def write(c, access, address, size, value, ignored):
            assert address == 0x40012024
            writes.append(value)

        def hook(c, address, size, ignored):
            if address == 0x1000:
                c.emu_stop()
            elif address == 0x3f918:
                dest, count = c.reg_read(UC_ARM_REG_R0), c.reg_read(UC_ARM_REG_R1)
                assert count == 20
                c.mem_write(dest, bytes(count))
                fixture.returned(c)
            elif address == 0x3f848:
                dest, source, count = [c.reg_read(r) for r in (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2)]
                assert source == 0x202000 and count == 16
                c.mem_write(dest, bytes(c.mem_read(source, count)))
                fixture.returned(c)
            elif address == 0x83b6c2:
                fixture.returned(c)  # Existing explicit brightness-timer boundary.
            elif address < 0x40000:
                raise AssertionError('Unexpected low-address helper: ' + hex(address))

        cpu.hook_add(UC_HOOK_CODE, hook)
        cpu.hook_add(UC_HOOK_MEM_READ, read, begin=0x40012000, end=0x40012fff)
        cpu.hook_add(UC_HOOK_MEM_WRITE, write, begin=0x40012000, end=0x40012fff)
        cpu.reg_write(UC_ARM_REG_R0, 0x202000)
        cpu.reg_write(UC_ARM_REG_R1, 16)
        cpu.emu_start(0x83af73, 0x1000, count=4000)
        assert (cpu.reg_read(UC_ARM_REG_PC) == 0x1000) == returned
        assert bytes(writes) == b'\x55\xaa' + frame
        assert bytes(cpu.mem_read(0x201ffc, 24)) == before
        assert read_addresses == {0x40012014}
        if returned:
            assert polls == [0x20, 0x20, 0x20]
            fixture.preserved(cpu, guard)
        else:
            assert len(polls) > 3 and set(polls[2:]) == {0x40}
        cases.append(dict(case=label, returned=returned, fifo_bytes=bytes(writes).hex(),
                          status_reads=len(polls), final_status=hex(tail_status),
                          no_rx_or_controller_ack_access=True, passed=True))
    paths = [Path(__file__), HERE / 'uart_layout.c', PARENT / 'check_native_transport.py',
             PARENT.parent / 'platform-port/check_stock_ports.py',
             SDK / 'inc/platform/rtl876x.h', SDK / 'inc/peripheral/rtl876x_uart.h',
             SDK / 'src/mcu/peripheral/rtl876x_uart.c',
             SDK / 'src/sample/io_sample/UART/GDMA/io_uart.c',
             PARENT.parent / 'runtime-port/stock17_nonradio.c']
    receipt = dict(original_sha256=fixture.PIN, command=command, cases=cases,
                   source_hashes={str(p): hashlib.sha256(p.read_bytes()).hexdigest() for p in paths},
                   substitutions=['existing ROM zero/copy helpers', 'brightness timer',
                                  'modeled UART LSR status and captured FIFO writes'],
                   strongest_return_contract='local FIFO submission/drain; no shift-empty or controller ACK',
                   bounded_native_progress=False, physical_completion_proved=False,
                   stock_display_exclusive_ownership_proved=False, device_calls=0,
                   flash_ready=False)
    (HERE / 'checks.json').write_text(json.dumps(receipt, indent=2) + '\n')
    print('PASS vendor M0+ UART layout; 2 discriminating native display cases; physical completion remains unproved')


if __name__ == '__main__':
    main()
