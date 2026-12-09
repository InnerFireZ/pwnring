#!/usr/bin/env python3
"""Audit the pinned ET_REL budget and a temporary layout diagnostic, never an image."""
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
import hashlib
import io
import json
import subprocess
import tempfile

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PIN = 'dec9b89ba59d6283541c2167377a7af7b9de93c33d7cd76a40f22185672435a2'
STOCK_PIN = '2d0f480efde36a17bdd1896020fff2a4f2b3105da72077b1d0b9664a29aaf1c2'
OBJECT = HERE / 'build/r11c-runtime-production-dec9.o'
STOCK = ROOT / 'firmware/original/R11C_1304/RT11C_1.00.17_251215.bin'
LINKER = ROOT / 'analysis/hid-project/tools/lld/usr/lib/llvm-21/bin/ld.lld'


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    assert sha(OBJECT) == PIN and sha(STOCK) == STOCK_PIN
    receipt_path = HERE / 'build/dec9-source-release-status.json'
    receipt_bytes = receipt_path.read_bytes()
    receipt = json.loads(receipt_bytes)
    production = receipt['production_preparation']
    assert production['object_sha256'] == PIN and not production['flash_ready']
    flash_budget = json.loads((HERE.parent / 'platform-port/flash-budget.json').read_bytes())
    start = 0x825fb0 + STOCK.stat().st_size
    ceiling = int(flash_budget['flash_limit'], 16)
    assert start == 0x8471cc and ceiling == 0x84a000
    capacity = ceiling - start
    assert capacity == flash_budget['append_only_room_bytes'] == 11828
    assert 0x825fb0 + flash_budget['reviewed_wrapper_ceiling_bytes'] == ceiling

    elf = ELFFile(io.BytesIO(OBJECT.read_bytes()))
    assert elf['e_type'] == 'ET_REL' and elf['e_machine'] == 'EM_ARM'
    symbols = elf.get_section_by_name('.symtab')
    missing = sorted(s.name for s in symbols.iter_symbols()
                     if s.name and s['st_shndx'] == 'SHN_UNDEF')
    assert missing == production['arm_partial']['unbound_symbols'] and len(missing) == 2
    allocated = [s for s in elf.iter_sections() if int(s['sh_flags']) & 2]
    queue = [s for s in allocated if s['sh_type'] == 'SHT_NOBITS']
    assert len(queue) == 1 and queue[0].name == '.bss.pwn_event_queue'
    assert int(queue[0]['sh_size']) == 600 and int(queue[0]['sh_addralign']) == 4
    flash = [s for s in allocated if s['sh_type'] != 'SHT_NOBITS']
    assert all(not int(s['sh_flags']) & 1 for s in flash)
    code = sum(int(s['sh_size']) for s in flash if int(s['sh_flags']) & 4)
    flash_sum = sum(int(s['sh_size']) for s in flash)
    assert flash_sum == production['flash_component_bytes'] == 12119
    assert code == production['arm_partial']['code_bytes'] == 11852
    assert sum(int(s['sh_size']) for s in allocated) == production['arm_partial']['allocated_bytes']
    assert not any(s.name.startswith(('.ARM.exidx', '.ARM.extab')) for s in allocated)

    cursor = start
    padding = []
    for section in flash:
        pad = (-cursor) % max(1, int(section['sh_addralign']))
        if pad:
            padding.append({'before_section': section.name, 'bytes': pad})
        cursor += pad + int(section['sh_size'])
    relocations, port_references = Counter(), Counter()
    for section in elf.iter_sections():
        if section['sh_type'] != 'SHT_REL':
            continue
        for relocation in section.iter_relocations():
            kind = int(relocation['r_info_type'])
            assert kind in (2, 10), kind
            relocations[{2: 'R_ARM_ABS32', 10: 'R_ARM_THM_CALL'}[kind]] += 1
            symbol = symbols.get_symbol(relocation['r_info_sym'])
            if symbol['st_shndx'] == 'SHN_UNDEF':
                port_references[symbol.name] += 1
    assert set(port_references) == set(missing)

    # Zero implementation bytes: these absolute symbols are layout placeholders only.
    with tempfile.TemporaryDirectory(prefix='pwnring-fit-layout-', dir='/tmp') as tmp:
        tmp = Path(tmp)
        script = tmp / 'layout.ld'
        script.write_text('SECTIONS { .text 0x8471cc : { *(.text*) } '
                          '.rodata : { *(.rodata*) } '
                          '.bss.pwn_event_queue 0x20e87c (NOLOAD) : { *(.bss.pwn_event_queue) } '
                          '.ARM.attributes 0 : { *(.ARM.attributes) } }\n')
        output = tmp / 'layout-diagnostic.elf'
        command = [str(LINKER), '-T', str(script), '--entry=qring_hid_register',
                   *[f'--defsym={name}=0x849ffd' for name in missing], str(OBJECT), '-o', str(output)]
        result = subprocess.run(command, text=True, capture_output=True, timeout=30)
        assert result.returncode == 0, result.stderr
        linked = ELFFile(io.BytesIO(output.read_bytes()))
        linked_symbols = list(linked.get_section_by_name('.symtab').iter_symbols())
        assert not any(s.name and s['st_shndx'] == 'SHN_UNDEF' for s in linked_symbols)
        thunks = [s.name for s in linked_symbols if 'Thunk' in s.name]
        linked_flash = [s for s in linked.iter_sections()
                        if int(s['sh_flags']) & 2 and s['sh_type'] != 'SHT_NOBITS']
        linked_end = max(int(s['sh_addr']) + int(s['sh_size']) for s in linked_flash)
        assert linked_end == cursor and not thunks
        linked_sections = [{'name': s.name, 'address': hex(int(s['sh_addr'])),
                            'bytes': int(s['sh_size'])} for s in linked_flash]
        queue_symbol = next(s for s in linked_symbols if s.name == 'runtime_event_queue_storage')
        assert int(queue_symbol['st_value']) == 0x20e87c
    assert not output.exists() and sha(OBJECT) == PIN and sha(STOCK) == STOCK_PIN
    assert receipt_path.read_bytes() == receipt_bytes
    stale = [name for name, expected in receipt['sources_sha256'].items()
             if sha(ROOT / name) != expected]
    report = {
        'checked_at_utc': datetime.now(timezone.utc).isoformat(),
        'scope': 'Pinned-object fit accounting and synthetic placement only; no implementation or image',
        'script_sha256': sha(Path(__file__)), 'object_sha256': PIN,
        'stock_sha256': STOCK_PIN, 'runtime_receipt_sha256': hashlib.sha256(receipt_bytes).hexdigest(),
        'runtime_receipt_checked_at_utc': receipt['checked_at_utc'],
        'runtime_receipt_source_hash_mismatches': stale,
        'linker_sha256': sha(LINKER),
        'flash': {'start': hex(start), 'ceiling': hex(ceiling), 'capacity_bytes': capacity,
                  'code_section_bytes': code, 'read_only_data_bytes': flash_sum - code,
                  'raw_allocated_flash_sum': flash_sum, 'nominal_remaining_bytes': capacity - flash_sum,
                  'flash_section_count': len(flash), 'unwind_allocated_bytes': 0,
                  'relocation_counts': dict(relocations),
                  'relocation_and_elf_metadata_in_flash_sum': False},
        'layout_diagnostic': {'output_sections': linked_sections,
                              'section_alignment_padding': padding,
                              'padding_bytes': cursor - start - flash_sum,
                              'aligned_current_object_span_bytes': cursor - start,
                              'end_exclusive': hex(cursor), 'remaining_bytes': ceiling - cursor,
                              'added_thunks': thunks, 'provider_body_bytes_included': 0,
                              'all_undefined_ports_replaced_by_synthetic_address': '0x849ffd',
                              'ram_queue_placement_synthetic': '0x20e87c',
                              'temporary_elf_deleted': True,
                              'actual_production_link_or_target_addresses_proven': False},
        'unresolved_ports': dict(sorted(port_references.items())),
        'private_ram': {'start': '0x20e030', 'end_exclusive': '0x20ec00', 'capacity_bytes': 3024,
                        'prefix_and_state_bytes': 2124, 'queue_bytes': 600,
                        'uart_reserved_bytes': 8, 'name_context_bytes': 74,
                        'remaining_bytes_before_new_storage': 218,
                        'compiled_boot_and_provider_bound': True,
                        'hardware_ownership_verified': False},
        'outstanding_budget': {'two_port_implementations_bytes': None,
                               'physical_and_source_epoch_adapters_bytes': None,
                               'boot_activation_and_provider_bytes': 0,
                               'placement_protocol_lease_and_display_completion_bytes': None,
                               'actual_final_alignment_and_veneers_bytes': None,
                               'minimum_additional_flash_bytes_proven': None,
                               'final_stack_and_irq_headroom_bytes_proven': None,
                               'reason': 'Bodies, exact placement and complete call/IRQ graph do not exist; no numeric minimum is justified'},
        'production_source_or_object_changed': False, 'hardware_tested': False,
        'firmware_image_created': False, 'complete_fit_proven': False, 'flash_ready': False,
    }
    (HERE / 'fit-accounting-dec9.json').write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps({'raw_flash_bytes': flash_sum, 'nominal_remaining': capacity - flash_sum,
                      'diagnostic_aligned_bytes': cursor - start,
                      'diagnostic_remaining': ceiling - cursor, 'unresolved_ports': len(missing),
                      'complete_fit_proven': False, 'flash_ready': False}))


if __name__ == '__main__':
    main()
