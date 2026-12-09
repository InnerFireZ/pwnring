#!/usr/bin/env python3
"""Static application CFG, frame and memory closure; no native/ROM execution."""
import collections
import hashlib
import json
from pathlib import Path
import struct

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from capstone.arm import ARM_OP_MEM, ARM_OP_IMM, ARM_OP_REG
from capstone.arm import ARM_REG_SP, ARM_REG_PC, ARM_REG_R0, ARM_REG_R1, ARM_REG_R2, ARM_REG_R3

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[5]
ORIGINAL = ROOT/'firmware/original/R11C_1304/RT11C_1.00.17_251215.bin'
PIN = '2d0f480efde36a17bdd1896020fff2a4f2b3105da72077b1d0b9664a29aaf1c2'
BASE = 0x825fb0
SPECS = (
    (0x83df6e, 0x83df2c, 0x83df7e, 41,
     '93a33f19051149f065e80814162a385a8657abe0573f8f99d51b5d32fc2ba4c2',
     {ARM_REG_R0}, {ARM_REG_R0, ARM_REG_R1}),
    (0x83df84, 0x83df84, 0x83e1b2, 279,
     'cdaf30d8c1d9e45fa9129d2360b9ef677c52044ca5e810b035a4d19365bc3d43',
     {ARM_REG_R0, ARM_REG_R1, ARM_REG_R2, ARM_REG_R3}, {ARM_REG_R0, ARM_REG_R1}),
    (0x83de78, 0x83de78, 0x83deda, 49,
     '0b1cd05ba1bd53cd009e6976769f3d8c5e6a1b542ed7613352b348ed29e193e9',
     {ARM_REG_R0, ARM_REG_R1}, {ARM_REG_R0}),
)
VOLATILE = {ARM_REG_R0, ARM_REG_R1, ARM_REG_R2, ARM_REG_R3}


def inspect(raw):
    assert hashlib.sha256(raw).hexdigest() == PIN
    decoder = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    decoder.detail = True
    results = []
    for entry, low, high, count, body_pin, inputs, outputs in SPECS:
        code = raw[low-BASE:high-BASE]
        assert hashlib.sha256(code).hexdigest() == body_pin
        queue = collections.deque([entry])
        seen, edges, exits = {}, {}, []
        while queue:
            address = queue.popleft()
            if address in seen:
                continue
            assert low <= address < high
            ins = next(decoder.disasm(raw[address-BASE:address-BASE+4], address, count=1))
            seen[address] = ins
            assert len(seen) <= count and ins.mnemonic not in ('bl', 'blx')
            successor = []
            if ins.mnemonic == 'bx':
                assert ins.op_str == 'lr'
                exits.append(address)
            elif ins.mnemonic == 'pop' and 'pc' in ins.op_str:
                exits.append(address)
            elif ins.mnemonic.startswith('b') and ins.operands[0].type == ARM_OP_IMM:
                successor.append(ins.operands[0].imm)
                if ins.mnemonic != 'b':
                    successor.append(address+ins.size)
            else:
                assert ARM_REG_PC not in ins.regs_access()[1]
                successor.append(address+ins.size)
            edges[address] = successor
            queue.extend(successor)
        assert len(seen) == count
        assert sum(i.size for i in seen.values()) == high-low
        deltas = {entry: 0}
        queue = collections.deque([entry])
        literal_reads, stack_accesses, frames = [], [], set()
        while queue:
            address = queue.popleft()
            ins, delta = seen[address], deltas[address]
            frames.add(delta)
            assert not ins.mnemonic.startswith(('ldm', 'stm', 'swp', 'vld', 'vst'))
            for operand in ins.operands:
                if operand.type != ARM_OP_MEM:
                    continue
                assert operand.mem.index == 0
                if operand.mem.base == ARM_REG_PC:
                    assert ins.mnemonic == 'ldr'
                    location = ((address+4)&~3)+operand.mem.disp
                    literal_reads.append(dict(site=hex(address), address=hex(location),
                                              value=hex(struct.unpack_from('<I', raw, location-BASE)[0])))
                else:
                    assert operand.mem.base == ARM_REG_SP
                    assert ins.mnemonic in ('ldr', 'str')
                    assert delta <= delta+operand.mem.disp and delta+operand.mem.disp+4 <= 0
                    stack_accesses.append(dict(site=hex(address), operation=ins.mnemonic,
                                               offset_from_entry_sp=delta+operand.mem.disp))
            after = delta
            if ins.mnemonic == 'push':
                after -= 4*len(ins.operands)
            elif ins.mnemonic == 'pop':
                after += 4*len(ins.operands)
            elif ARM_REG_SP in ins.regs_access()[1]:
                assert ins.mnemonic in ('add', 'sub')
                assert ins.operands[0].type == ARM_OP_REG and ins.operands[0].reg == ARM_REG_SP
                assert ins.operands[-1].type == ARM_OP_IMM
                after += (1 if ins.mnemonic == 'add' else -1)*ins.operands[-1].imm
            if address in exits:
                assert after == 0
            for target in edges[address]:
                if target in deltas:
                    assert deltas[target] == after
                else:
                    deltas[target] = after
                    queue.append(target)
        assert len(deltas) == count
        live = {address: set() for address in seen}
        changed = True
        while changed:
            changed = False
            for address in reversed(sorted(seen)):
                reads, writes = map(set, seen[address].regs_access())
                out = set(outputs) if address in exits else set()
                for target in edges[address]:
                    out |= live[target]
                current = (reads | (out-writes)) & VOLATILE
                if current != live[address]:
                    live[address] = current
                    changed = True
        assert live[entry] == inputs
        results.append(dict(entry=hex(entry), code_range=[hex(low), hex(high)],
                            code_sha256=body_pin, instruction_count=count,
                            code_bytes=len(code), maximum_stack_bytes=-min(frames),
                            incoming_argument_registers=sorted(decoder.reg_name(r) for r in live[entry]),
                            observed_result_registers=sorted(decoder.reg_name(r) for r in outputs),
                            literal_reads=literal_reads, stack_accesses=stack_accesses,
                            global_reads=[], global_writes=[], calls=[],
                            local_cfg_edges={hex(a):[hex(t) for t in targets] for a,targets in sorted(edges.items())},
                            returns=[hex(a) for a in sorted(exits)],
                            instructions=[f'{i.address:08x}: {i.bytes.hex()} {i.mnemonic} {i.op_str}'
                                          for a,i in sorted(seen.items())]))
    return results


def main():
    raw = ORIGINAL.read_bytes()
    routines = inspect(raw)
    bad = bytearray(raw)
    bad[0x83df84-BASE] ^= 1
    try:
        inspect(bad)
    except AssertionError:
        pass
    else:
        raise AssertionError('changed original accepted')
    report = dict(source=str(ORIGINAL), source_sha256=PIN, image_base=hex(BASE),
                  routines=routines, total_instructions=369,
                  shared_local_tail='83df6e branches to83df2c; included in its CFG',
                  source_owned_global_accesses=[], protected_or_rom_bodies_followed=False,
                  argument_register_dependencies_proved=True,
                  numeric_bit_exact_semantics_exhaustively_proved=False,
                  public_abi_reference='https://github.com/ARM-software/abi-aa/blob/2025Q1/rtabi32/rtabi32.rst',
                  symbol_names_at_application_addresses_independently_proved=False,
                  changed_original_refusals=1, native_execution=False, device_actions=0,
                  canonical_changes=False, retirement_approved=False, flash_ready=False,
                  checker_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest())
    (HERE/'math-checks.json').write_text(json.dumps(report,indent=2)+'\n')
    print('PASS:3 APP numeric CFGs/369 instructions; own-stack+literal only; no calls/global accesses; input registers pinned')


if __name__ == '__main__':
    main()
