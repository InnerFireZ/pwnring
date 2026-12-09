#!/usr/bin/env python3
"""Actual captured Thumb producer/context checks with synthetic RAM and external calls."""
import hashlib
import json
from pathlib import Path
import struct

from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_MODE_MCLASS, UC_HOOK_CODE
from unicorn.arm_const import (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2,
                               UC_ARM_REG_R3, UC_ARM_REG_SP, UC_ARM_REG_LR,
                               UC_ARM_REG_PC)

HERE = Path(__file__).resolve().parent
CAPTURES = HERE.parents[1] / 'stock-code-probe'
SPECS = [(0x816154, 'eighth-00816154.sample'), (0x816254, 'eighth-00816254.sample'),
         (0x820080, 'seventh-00820080.sample'), (0x820100, 'eighth-00820100.sample'),
         (0x81e0a4, 'eighth-0081e0a4.sample'), (0x81d934, 'eighth-0081d934.sample'),
         (0x81ecd0, 'eighth-0081ecd0.sample'), (0x816094, 'ninth-00816094.sample'),
         (0x815db0, 'tenth-00815db0.sample'), (0x816404, 'tenth-00816404.sample'),
         (0x81eb80, 'seventh-0081eb80.sample'), (0x815a4c, 'eleventh-00815a4c.sample'),
         (0x815b4c, 'eleventh-00815b4c.sample'), (0x81f298, 'eleventh-0081f298.sample'),
         (0x81f398, 'twelfth-0081f398.sample'), (0x80e768, 'fifth-0080e768.sample'),
         (0x81d314, 'thirteenth-0081d314.sample'), (0x81dd18, 'thirteenth-0081dd18.sample'),
         (0x81de18, 'fourteenth-0081de18.sample'), (0x81d9bc, 'fourteenth-0081d9bc.sample'),
         (0x81dabc, 'fifteenth-0081dabc.sample'), (0x81f784, 'fifteenth-0081f784.sample'),
         (0x81f884, 'sixteenth-0081f884.sample'), (0x81f984, 'sixteenth-0081f984.sample'),
         (0x81f620, 'seventeenth-0081f620.sample'), (0x81fa78, 'seventeenth-0081fa78.sample')]
EXPECTED = {
    'eighth-00816154.sample': '118426c031ae00d4f5c49e3b7d5d0ae5f9c5789ae4e9ce24848057ac4966f955',
    'eighth-00816254.sample': '2d16585ecde7a48fa71fc4c713eb9cf5168d05b2423a6cac27ef5b586a0178ab',
    'seventh-00820080.sample': 'da0800ba4d30fb3fb6447b2cc90e3ccebf2cee6d650eb580cfda9271d575bb0b',
    'eighth-00820100.sample': '83a62aaf3423c62645654301092c0bdad03f7f356285cc89e913adf2bf70e171',
    'eighth-0081e0a4.sample': '6740edc012c83311085376087d74c279f00ef05d9e5462a9d6180e5a8130d76c',
    'eighth-0081d934.sample': 'e50c9eb0405cd4191104480252d1589f061e7d016f909029ce534f5782b1b416',
    'eighth-0081ecd0.sample': 'c957021febcf4615e0a79905f46fcccb496f6cbc0feaeaa05b63ebdd79d75353',
    'ninth-00816094.sample': '4625d05ceb614be64d9832441dd99dcfb13f1eb2dcf8d8d96dde858e7fd5137c',
    'tenth-00815db0.sample': 'a8756aaded18fbd9c9588232f7d8350ed36e563e6366682c75dc70f9db5e98f5',
    'tenth-00816404.sample': '78aae0c46459fc57dd196db5cce96f7cd925beb88b25bd8ffdc20b796629a291',
    'seventh-0081eb80.sample': '5acbd1212f24b74ff585a61feb5c2c181e75f560867c8b519b150663951da3db',
    'eleventh-00815a4c.sample': 'f8d5799d8a325c65530302e04d888052162c2eecbf1196514ca04f80cbde53bf',
    'eleventh-00815b4c.sample': 'f4e94a8fb3e803dbbec9b67f1d327633d92d9acd7d6adec10d9b0a2a91b6f049',
    'eleventh-0081f298.sample': '8d27c5bee3190ead96f0a20f6b643cbefe90ce85e8f5b5f73020d35f17b71bee',
    'twelfth-0081f398.sample': 'c2baacc91c0d10cbaf6e301954a4c050aac1506abfa4e3a898ecdf8bd9909738',
    'fifth-0080e768.sample': '0cfc073618cfd424ba9a06461069db7de7be0f2d9b50c4b93fcecff5e520144e',
    'thirteenth-0081d314.sample': 'a2baf178c4e6dacaedcb03a673d67fac59ee5cac8405e69151b81b82bba058d5',
    'thirteenth-0081dd18.sample': '95ce495e427a89bd5f24b82ab81df9a971b7fd6235fe0d541f35ec5cf653588e',
    'fourteenth-0081de18.sample': '47a32121c1627f987d561a30a26cf6fa26a5e6f318a5e719dca9bb5856f88377',
    'fourteenth-0081d9bc.sample': '88926aac979e0bbdbf7e70a04286dca79b1b5d90d94e068be53b91cd99240d52',
    'fifteenth-0081dabc.sample': '3545b27904df5acdf080fe3bb0e1e0e444188bd254938daa8032fa7b36d9fd3c',
    'fifteenth-0081f784.sample': '0fa619b88eb3a5312a067a07cd4970a54fd067e4b6aa128198a31de5579461db',
    'sixteenth-0081f884.sample': '706582c4060349645f2548502a03a5c8ed9bfe1c4246cd704d1a09352052721f',
    'sixteenth-0081f984.sample': 'f050376ac328b3f8231a64fea456d0d781a3b626c39afe95043ecad81b8b10f3',
    'seventeenth-0081f620.sample': '45977f81b4f86cd79df79d615b50f1c9c5b58e292aae970d41662ca6332dcf10',
    'seventeenth-0081fa78.sample': '4b8b71445b9a704c84275b8f4f3b6b959da7e9e171b6660d5f5516e7f81aa4d0',
}
REGS = [UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3]


def returned(cpu, result=None):
    if result is not None:
        cpu.reg_write(UC_ARM_REG_R0, result)
    cpu.reg_write(UC_ARM_REG_PC, cpu.reg_read(UC_ARM_REG_LR))


def word(cpu, address, value):
    cpu.mem_write(address, struct.pack('<I', value))


def setup():
    cpu = Uc(UC_ARCH_ARM, UC_MODE_THUMB | UC_MODE_MCLASS)
    cpu.mem_map(0, 0x40000)
    cpu.mem_map(0x800000, 0x50000)
    cpu.mem_map(0x200000, 0x20000)
    pages = []
    for address, name in SPECS:
        data = (CAPTURES / name).read_bytes()
        assert hashlib.sha256(data).hexdigest() == EXPECTED[name]
        for start, size in pages:
            lo, hi = max(address, start), min(address + len(data), start + size)
            if lo < hi:
                assert bytes(cpu.mem_read(lo, hi-lo)) == data[lo-address:hi-address], 'Captured code overlap changed'
        cpu.mem_write(address, data)
        pages.append((address, len(data)))
    cpu.reg_write(UC_ARM_REG_SP, 0x203000)
    cpu.reg_write(UC_ARM_REG_LR, 0x1001)
    return cpu, pages


def run(cpu, pages, entry, arguments, special):
    for reg, value in zip(REGS, arguments):
        cpu.reg_write(reg, value)

    def hook(emu, address, size, ignored):
        if address == 0x1000:
            emu.emu_stop(); return
        if special(emu, address):
            return
        if address == 0x5aa8:  # Logger: no hardware, no arguments dereferenced.
            returned(emu); return
        if address == 0x3f848:  # memcpy with an explicitly bounded synthetic source.
            dst, src, count = [emu.reg_read(r) for r in REGS[:3]]
            assert count == 6
            emu.mem_write(dst, bytes(emu.mem_read(src, count)))
            returned(emu); return
        assert any(a <= address and address+size <= a+n for a,n in pages), f'Unread instruction {address:#x}'

    handle = cpu.hook_add(UC_HOOK_CODE, hook)
    try:
        cpu.emu_start(entry | 1, 0x1000, count=5000)
    finally:
        cpu.hook_del(handle)
    assert cpu.reg_read(UC_ARM_REG_PC) == 0x1000
    return cpu.reg_read(UC_ARM_REG_R0)


def producer_checks():
    checks = []
    for mode, callback_present, queue_results in [(0, True, []), (0, False, []),
                                                (1, True, [1, 1]), (1, True, [0]),
                                                (1, True, [1, 0])]:
        cpu, pages = setup()
        message = struct.pack('<HHI', 0, 5, 0x12345603)
        cpu.mem_write(0x202300, message)
        cpu.mem_write(0x207455, bytes([mode]))
        word(cpu, 0x207768, 0x202101 if callback_present else 0)
        word(cpu, 0x207860, 0x11111111)  # Event queue, entirely synthetic.
        word(cpu, 0x207864, 0x22222222)  # IO queue, entirely synthetic.
        callbacks, queues = [], []

        def special(emu, address):
            if address == 0x202100:
                kind, wrapper = [emu.reg_read(r) for r in REGS[:2]]
                ptr = struct.unpack('<I', bytes(emu.mem_read(wrapper, 4)))[0]
                assert kind == 0xb0 and ptr == 0x202300
                callbacks.append({'message_copy': bytes(emu.mem_read(ptr, 8)).hex(),
                                  'callback_wrapper_on_stack': 0x202f00 <= wrapper < 0x203000})
                returned(emu, 0x55aa55aa); return True
            if address == 0x12ed6:
                queue, ptr, wait = [emu.reg_read(r) for r in REGS[:3]]
                assert wait == 0
                if not queues:
                    assert queue == 0x22222222 and bytes(emu.mem_read(ptr, 8)) == message
                else:
                    assert queue == 0x11111111 and bytes(emu.mem_read(ptr, 1)) == b'\x02'
                index = len(queues)
                queues.append(hex(queue))
                returned(emu, queue_results[index]); return True
            return False

        run(cpu, pages, 0x81622c, [0x202300], special)
        assert len(callbacks) == int(mode == 0 and callback_present)
        assert len(queues) == len(queue_results)
        assert bytes(cpu.mem_read(0x202300, 8)) == message
        checks.append({'name': 'emitter', 'mode': mode, 'callback_present': callback_present,
                       'queue_results': queue_results, 'callbacks': callbacks,
                       'queue_order': queues, 'passed': True})
    for current, previous, emitted in [(1,0,True),(0,0,False),(2,0,False),(0x40,0,True)]:
        cpu, pages = setup()
        cpu.mem_write(0x207455, b'\0')
        word(cpu, 0x207768, 0x202101)
        cpu.mem_write(0x20775c, bytes([current, previous, 0, 0]))
        callbacks = []

        def special(emu, address):
            if address != 0x202100:
                return False
            kind, wrapper = [emu.reg_read(r) for r in REGS[:2]]
            ptr = struct.unpack('<I', bytes(emu.mem_read(wrapper, 4)))[0]
            data = bytes(emu.mem_read(ptr, 8))
            assert kind == 0xb0 and data == struct.pack('<HHBBH', 0, 1, current, 0, 0x2345)
            assert bytes(emu.mem_read(0x20775d, 1)) == bytes([previous])
            callbacks.append(data.hex())
            returned(emu, 0); return True

        run(cpu, pages, 0x816154, [0x2345], special)
        assert bool(callbacks) == emitted
        assert bytes(cpu.mem_read(0x20775d, 1)) == bytes([current if emitted else previous])
        checks.append({'name':'state_constructor', 'current':current,'previous':previous,
                       'emitted':emitted,'previous_snapshot_updated_after_callback':emitted,'passed':True})
    return checks


def context_checks():
    checks = []
    for entry in [0x81ecd0, 0x81ed08]:
        for connection, active, success in [(0,1,True),(0,0,False),(1,1,False),(0,2,entry==0x81ecd0)]:
            cpu, pages = setup()
            cpu.mem_write(0x207781, b'\x01')
            word(cpu, 0x207784, 0x202400)
            cpu.mem_write(0x202400, bytes([active]))
            cpu.mem_write(0x20240c, b'\x01\x01\x02\x03\x04\x05\xc0')
            cpu.mem_write(0x202414, struct.pack('<H', 0x1234))
            cpu.mem_write(0x202300, b'\x55'*32)
            result = run(cpu, pages, entry, [connection,0x202308,0x202318], lambda c,a:False)
            if entry == 0x81ed08:
                assert result == (0x1234 if success else 0xffff)
            else:
                assert result == int(success)
                expected = bytearray(b'\x55'*32)
                if success:
                    expected[8:14]=b'\x01\x02\x03\x04\x05\xc0';expected[24]=1
                assert bytes(cpu.mem_read(0x202300,32)) == bytes(expected)
            checks.append({'name':'link_context','entry':hex(entry),'connection':connection,
                           'active':active,'success':success,'passed':True})
    for valid in [False,True]:
        for internal_result in [0,1]:
            cpu, pages = setup()
            word(cpu,0x207784,0x202400)
            cpu.mem_write(0x202414,struct.pack('<H',0x1234))
            cpu.mem_write(0x207744,struct.pack('<H',0x5678))
            cpu.mem_write(0x207452,b'\x09')
            requests=[]

            def special(emu,address):
                if address==0x81f6b4:
                    assert [emu.reg_read(r) for r in REGS[:2]]==[0x824a59,0]
                    returned(emu,int(valid));return True
                if address==0x811942:
                    args=[emu.reg_read(r) for r in REGS[:3]]
                    assert args==[0x1234,0x5678,9]
                    requests.append(args);returned(emu,internal_result);return True
                return False

            result=run(cpu,pages,0x81e0a4,[0],special)
            assert result==(0 if valid else 4) and bool(requests)==valid
            checks.append({'name':'authenticate','connection_check':valid,
                           'mock_internal_result':internal_result,'api_status':result,
                           'internal_result_ignored':valid,'passed':True})
    return checks


def main():
    checks=producer_checks()+context_checks()
    report={'checks':checks,'passed':True,
            'source_sha256':{n:EXPECTED[n] for _,n in SPECS},
            'substitutions':['ROM logger5aa8','ROM memcpy3f848','Queue send12ed6','Callback202100','Connection validator81f6b4','Authentication request811942'],
            'proof':'Actual captured state construction, synchronous B0 callback branch, queue branch, current connection table addressing and authentication wrapper. All RAM is synthetic.',
            'limits':['Callback producer thread and global ordering across different callers remain unverified.','Current raw peer address plus handle is useful context, not a unique generation token.','Authentication status0 ignores internal request result and never proves completion.'],
            'producer_callback_boundary_verified':True,'producer_epoch_ordering_verified':False,
            'hardware_bindings_enabled':False,'live_controller_operations':False,'flash_ready':False}
    (HERE/'native-producer-checks.json').write_text(json.dumps(report,indent=2)+'\n')
    print(f'{len(checks)} native producer/context cases PASS; callback boundary verified, epoch ordering unverified')


if __name__=='__main__':
    main()
