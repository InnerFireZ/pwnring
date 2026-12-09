#!/usr/bin/env python3
"""Fixed root-approved callback-range diagnostic; canonical packing unchanged."""
from pathlib import Path
import hashlib,io,json,subprocess,sys
from unittest.mock import patch
from elftools.elf.elffile import ELFFile
HERE=Path(__file__).resolve().parent;WORK=HERE/'bb6a';LAYOUT=HERE.parents[1];ROOT=LAYOUT.parents[2]
sys.path.insert(0,str(LAYOUT))
import validate_elf,reviewed_patches
PIN='bb6a7589389874eca684e035f79edd439e59fa09d9b218235d66b5083410b256'
CPIN='646120049a50a3a71b128f11183e027c1e34c1b73bcbda434a8ff90e032fa894'
def sha(b):return hashlib.sha256(b).hexdigest()

def main():
    WORK.mkdir(exist_ok=True)
    canonical=[LAYOUT/n for n in ['current-ring.ld','validate_elf.py','reviewed_patches.py','assemble_current.py']]
    before={str(p):sha(p.read_bytes()) for p in canonical}
    contract_path=LAYOUT.parent/'legacy-hid-retirement/callback-reclaim-review/callback-contract.json'
    assert sha(contract_path.read_bytes())==CPIN;contract=json.loads(contract_path.read_text())
    review=LAYOUT.parent/'placement-integration/callback-range-review.json';approval=json.loads(review.read_text())
    assert approval['contract_sha256']==CPIN and approval['offline_packing_experiment_allowed'] and not approval['release_approved']
    original=validate_elf.STOCK.read_bytes();assert sha(original)==validate_elf.STOCK_PIN
    for item in contract['unchanged_neighbor_guards']+contract['required_disable_patches']:
        a=int(item['address'],16)-0x825fb0;expected=bytes.fromhex(item['expected']);assert original[a:a+len(expected)]==expected
    ranges=tuple((int(r['start'],16),int(r['end_exclusive'],16),r['sha256']) for r in contract['overwrite_ranges'])
    assert [(a,z) for a,z,_ in ranges]==[(0x83a7a8,0x83a842),(0x83a844,0x83a8ac),(0x83a8ae,0x83a934)]
    runtime=LAYOUT.parent/'runtime-port/placement-binding';qualification=json.loads((runtime/'checks.json').read_text())
    candidate=(ROOT/qualification['candidate_path']).read_bytes();assert sha(candidate)==PIN==qualification['candidate_sha256']
    for name,pin in qualification['source_sha256'].items():
        p=ROOT/name;assert sha(p.read_bytes())==pin;(WORK/p.name).write_bytes(p.read_bytes())
    for name in ['checks.json','commands.json']:(WORK/name).write_bytes((runtime/name).read_bytes())
    (WORK/'candidate.o').write_bytes(candidate)
    baseline=canonical[0].read_text();assert baseline==(HERE/'current-ring.ld').read_text()
    script=baseline.replace('  APPEND (rx)',
        '  CALLBACK_E (rx) : ORIGIN = 0x83a7a8, LENGTH = 0x9a\n'
        '  CALLBACK_F (rx) : ORIGIN = 0x83a844, LENGTH = 0x68\n'
        '  CALLBACK_G (rx) : ORIGIN = 0x83a8ae, LENGTH = 0x86\n  APPEND (rx)')
    script=script.replace(' flash PT_LOAD FLAGS(5);',' callback_e PT_LOAD FLAGS(5); callback_f PT_LOAD FLAGS(5); callback_g PT_LOAD FLAGS(5); flash PT_LOAD FLAGS(5);')
    script=script.replace('  .text : { *(.text*) }',
        '  .callback_e : { *(.text.pwn_placement_prepare) *(.text.pwn_stock17_menu_restore) *(.text.pwn_stock17_menu_next) } > CALLBACK_E :callback_e\n'
        '  .callback_f : { *(.text.pwn_stock17_name_set) } > CALLBACK_F :callback_f\n'
        '  .callback_g : { *(.text.pwn_stock17_button_gpio) } > CALLBACK_G :callback_g\n'
        '  .text : { *(.text*) }')
    (WORK/'extended-diagnostic.ld').write_text(script)
    command=[str(ROOT/'analysis/hid-project/tools/lld/usr/lib/llvm-21/bin/ld.lld'),'--no-undefined','--fatal-warnings','--orphan-handling=error','--sort-section=alignment','-T',str(WORK/'extended-diagnostic.ld'),'-Map='+str(WORK/'extended-map.txt'),str(WORK/'candidate.o'),'-o',str(WORK/'extended-diagnostic.elf')]
    subprocess.run(command,check=True,capture_output=True,text=True,timeout=60)
    linked=(WORK/'extended-diagnostic.elf').read_bytes();elf=ELFFile(io.BytesIO(linked));source=ELFFile(io.BytesIO(candidate))
    with patch.object(validate_elf,'RECLAIMED_RANGES',validate_elf.RECLAIMED_RANGES+ranges):
        validation=validate_elf.validate_bytes(linked);plan=reviewed_patches.from_bytes(linked)
    try:validate_elf.validate_bytes(linked)
    except ValueError as error:
        canonical_refusal=str(error);assert 'outside flash/private RAM contract' in canonical_refusal
    else:raise AssertionError('Canonical validator accepted experimental ranges')
    assert len(plan['reviewed_patches'])==23
    symbols={s.name:s for s in elf.get_section_by_name('.symtab').iter_symbols()}
    assert all(n in symbols and symbols[n]['st_shndx']!='SHN_UNDEF' for n in qualification['roots']+qualification['staging_exports'])
    exports={s.name for s in source.get_section_by_name('.symtab').iter_symbols() if s['st_info']['bind']=='STB_GLOBAL' and s['st_info']['type']=='STT_FUNC'}
    assert exports<=symbols.keys()
    input_flash=sum(s['sh_size'] for s in source.iter_sections() if s['sh_flags']&2 and not s['sh_flags']&1 and s['sh_type']!='SHT_NOBITS');assert input_flash==14053
    placements={s.name:dict(start=hex(s['sh_addr']),bytes=s['sh_size'],end_exclusive=hex(s['sh_addr']+s['sh_size'])) for s in elf.iter_sections() if s['sh_flags']&2 and s['sh_size']}
    end=max(s['sh_addr']+s['sh_size'] for s in elf.iter_sections() if s['sh_flags']&2 and s['sh_size'] and s['sh_addr']>=0x8471cc);end4=(end+3)&~3
    retirement=[p for p in plan['reviewed_patches'] if p['address']=='0x83a964'];assert len(retirement)==1 and retirement[0]['replacement']=='ff207047'
    # None of the linked payload can overwrite retained entry stubs, callback
    # pointers, the adjacent generic sender, or the preserved literal pool.
    protected=[(int(p['address'],16),len(bytes.fromhex(p['replacement']))) for p in contract['required_disable_patches']]
    protected += [(0x83a934,48),(0x83a964,4),(0x83a9a8,32),(0x845e2c,12)]
    for section in elf.iter_sections():
        if section['sh_flags']&2 and not section['sh_flags']&1 and section['sh_size']:
            a,z=section['sh_addr'],section['sh_addr']+section['sh_size']
            assert all(not (a<p+n and z>p) for p,n in protected)
    assert {str(p):sha(p.read_bytes()) for p in canonical}==before
    receipt=dict(candidate_sha256=PIN,elf_sha256=sha(linked),contract_sha256=CPIN,root_review_sha256=sha(review.read_bytes()),command=command,
        canonical_sources_unchanged=before,actual_final_placements=placements,append_end_exclusive=hex(end),append_rounded4_end=hex(end4),append_headroom_bytes=0x84a000-end4,
        canonical_validator_still_refuses_diagnostic_ranges=canonical_refusal,retained_stubs_table_generic_sender_pool_excluded_from_elf=True,
        diagnostic_script_sha256=sha(Path(__file__).read_bytes()),review_sha256=sha((HERE/'README.md').read_bytes()),
        callback_bytes_selected=sum(placements[n]['bytes'] for n in ['.callback_e','.callback_f','.callback_g']),raw_input_flash_bytes=input_flash,
        roots_retained=qualification['roots'],staging_exports_retained=qualification['staging_exports'],global_function_exports_retained=len(exports),validation=validation,
        existing_23_patch_plan=plan['reviewed_patches'],mandatory_new_entry_patches=contract['required_disable_patches'],registration_retired_precondition_checked=True,
        callback_table_unchanged_required=True,native_adapters_added=False,caller_state36_not_allocated=True,no_gc_or_icf=True,firmware_serializer_invoked=False,
        firmware_package_written=False,canonical_packing_modified=False,operational_display_ownership_proved=False,release_approved=False,flash_ready=False)
    (WORK/'extended-fit.json').write_text(json.dumps(receipt,indent=2)+'\n')
    print(json.dumps(dict(elf_sha256=receipt['elf_sha256'],append_headroom_bytes=receipt['append_headroom_bytes'],callback_bytes_selected=receipt['callback_bytes_selected'],raw_input_flash_bytes=input_flash,flash_ready=False)))

if __name__=='__main__':main()
