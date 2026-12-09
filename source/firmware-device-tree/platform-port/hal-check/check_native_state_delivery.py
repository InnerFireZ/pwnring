#!/usr/bin/env python3
"""Captured state-constructor/emitter delivery failures; synthetic queues only."""
import json
import struct

from unicorn.arm_const import UC_ARM_REG_LR, UC_ARM_REG_SP

from check_native_producer import EXPECTED, HERE, REGS, setup, run, returned, word


def main():
    checks = []
    for name, mode, callback, queue_results in [
        ('direct_callback', 0, True, []),
        ('direct_without_callback', 0, False, []),
        ('both_queue_sends_accepted', 1, False, [1, 1]),
        ('io_queue_rejected', 1, False, [0]),
        ('wakeup_queue_rejected', 1, False, [1, 0]),
    ]:
        cpu, pages = setup()
        cpu.mem_write(0x207455, bytes([mode]))
        cpu.mem_write(0x20775b, b'\x55\x01\x00\x00\x00\x00\x00\x55')
        word(cpu, 0x207768, 0x202101 if callback else 0)
        word(cpu, 0x207860, 0x11111111)
        word(cpu, 0x207864, 0x22222222)
        message = struct.pack('<HHBBH', 0, 1, 1, 0, 0x2345)
        actions = []

        def special(emu, address):
            if address == 0x202100:
                kind, wrapper = [emu.reg_read(r) for r in REGS[:2]]
                pointer = struct.unpack('<I', bytes(emu.mem_read(wrapper, 4)))[0]
                assert kind == 0xb0 and bytes(emu.mem_read(pointer, 8)) == message
                assert bytes(emu.mem_read(0x20775d, 1)) == b'\x00'
                actions.append('callback')
                returned(emu, 0)
                return True
            if address == 0x12ed6:
                queue, pointer, wait = [emu.reg_read(r) for r in REGS[:3]]
                index = len(actions)
                assert wait == 0 and bytes(emu.mem_read(0x20775d, 1)) == b'\x00'
                if index == 0:
                    assert queue == 0x22222222 and bytes(emu.mem_read(pointer, 8)) == message
                else:
                    assert queue == 0x11111111 and bytes(emu.mem_read(pointer, 1)) == b'\x02'
                actions.append('io_send' if index == 0 else 'wakeup_send')
                returned(emu, queue_results[index])
                return True
            return False

        run(cpu, pages, 0x816154, [0x2345], special)
        assert actions == (['callback'] if callback else
                           ['io_send', 'wakeup_send'][:len(queue_results)])
        assert bytes(cpu.mem_read(0x20775b, 8)) == b'\x55\x01\x01\x00\x00\x00\x00\x55'
        assert cpu.reg_read(UC_ARM_REG_SP) == 0x203000
        # Installing a callback/fixing queues later does not replay unchanged state.
        first_actions = list(actions)
        word(cpu, 0x207768, 0x202101)
        cpu.reg_write(UC_ARM_REG_LR, 0x1001)
        run(cpu, pages, 0x816154, [0x2345], special)
        assert actions == first_actions and cpu.reg_read(UC_ARM_REG_SP) == 0x203000
        checks.append({'name': name, 'mode': mode, 'first_actions': first_actions,
                       'queue_results': queue_results,
                       'previous_state_updated_without_delivery_ack': True,
                       'unchanged_state_retried': False, 'passed': True})

    report = {'checks': checks, 'passed': True,
              'source_sha256': {name: EXPECTED[name] for name in
                                ['eighth-00816154.sample', 'eighth-00816254.sample']},
              'actual_code': ['state comparator/constructor816154->8161c0',
                              'direct/queued emitter81622c'],
              'evidence': 'Native8161b0 updates previous-state byte20775d after the emitter returns, including missing callback and either queue-send failure. A second unchanged-state call emits nothing.',
              'substitutions': ['synthetic RAM/queues', 'queue_send12ed6 return values',
                                'callback202100', 'ROM logger5aa8'],
              'limits': ['Queue-full conditions and late installation are synthetic; no live loss rate is measured.',
                         'Successful queue submission is not proof of consumer delivery.',
                         'CONNECT2/AUTH5 source ordering and original instance remain unproven.'],
              'hardware_tested': False, 'hardware_bindings_enabled': False,
              'firmware_image_created': False, 'flash_ready': False}
    (HERE / 'native-state-delivery-checks.json').write_text(json.dumps(report, indent=2) + '\n')
    print(f'{len(checks)} native state delivery cases PASS; unchanged state is not retried')


if __name__ == '__main__':
    main()
