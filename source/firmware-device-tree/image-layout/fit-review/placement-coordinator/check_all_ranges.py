#!/usr/bin/env python3
"""Fixed offline bb6a experiment; refuses until both root reviews exist."""
from pathlib import Path
import hashlib,io,json,subprocess,sys
from unittest.mock import patch
from elftools.elf.elffile import ELFFile
HERE=Path(__file__).resolve().parent;LAYOUT=HERE.parents[1];ROOT=LAYOUT.parents[2];WORK=HERE/'all-ranges-bb6a'
sys.path.insert(0,str(LAYOUT))
import validate_elf,reviewed_patches
PIN='bb6a7589389874eca684e035f79edd439e59fa09d9b218235d66b5083410b256'
CONTRACTS=[('callback','646120049a50a3a71b128f11183e027c1e34c1b73bcbda434a8ff90e032fa894'),('sender','87d716ab89ba31a74e21de6556c37fb8fd69030ee8ef148988959907bd971063')]
def sha(b):return hashlib.sha256(b).hexdigest()
def main():
    contracts=[];reviews={}
    for kind,pin in CONTRACTS:
        file=LAYOUT.parent/f'legacy-hid-retirement/{kind}-reclaim-review/{kind}-contract.json'
        assert sha(file.read_bytes())==pin;contract=json.loads(file.read_text());contracts.append(contract)
        review_file=LAYOUT.parent/f'placement-integration/{kind}-range-review.json'
        review=json.loads(review_file.read_text())
        assert review['contract_sha256']==pin and review['offline_packing_experiment_allowed'] and not review['release_approved']
        reviews[str(review_file)]=sha(review_file.read_bytes())
    canonical=[LAYOUT/n for n in ['current-ring.ld','validate_elf.py','reviewed_patches.py','assemble_current.py']];before={str(p):sha(p.read_bytes()) for p in canonical}
    assert canonical[0].read_bytes()==(HERE/'current-ring.ld').read_bytes()
    original=validate_elf.STOCK.read_bytes();assert sha(original)==validate_elf.STOCK_PIN
    for contract in contracts:
        assert contract['prerequisite_contract_sha256']=='f1da2f8127b665902f46bb454106317a9abf2ae3d9c8fbf83a8e217d0a9c2f27'
        for item in contract['unchanged_neighbor_guards']+contract['required_disable_patches']:
            at=int(item['address'],16)-0x825fb0;expected=bytes.fromhex(item['expected']);assert original[at:at+len(expected)]==expected
    ranges=tuple((int(r['start'],16),int(r['end_exclusive'],16),r['sha256']) for c in contracts for r in c['overwrite_ranges'])
    assert [(a,z) for a,z,_ in ranges]==[(0x83a7a8,0x83a842),(0x83a844,0x83a8ac),(0x83a8ae,0x83a934),(0x829cee,0x829d22),(0x829d24,0x829d4c),(0x829d4e,0x829d9a),(0x829d9c,0x829dc4),(0x829dc8,0x829dfc)]
    candidate=(HERE/'bb6a/candidate.o').read_bytes();assert sha(candidate)==PIN
    assert sha((HERE/'bb6a/extended-fit.json').read_bytes())=='3c11221654006ddc2335e4256e0b72c0ed0464e1d6f097586eac757e68c72ffa'
    assert sha((HERE/'bb6a/extended-diagnostic.ld').read_bytes())=='4ceb1fb150bf5af978e0fffeaad829eaf494fb11420355696701d688769ffa8b'
    script=(HERE/'bb6a/extended-diagnostic.ld').read_text()
    script=script.replace('  APPEND (rx)',
        '  SENDER_H (rx) : ORIGIN = 0x829cee, LENGTH = 0x34\n'
        '  SENDER_I (rx) : ORIGIN = 0x829d24, LENGTH = 0x28\n'
        '  SENDER_J (rx) : ORIGIN = 0x829d4e, LENGTH = 0x4c\n'
        '  SENDER_K (rx) : ORIGIN = 0x829d9c, LENGTH = 0x28\n'
        '  SENDER_L (rx) : ORIGIN = 0x829dc8, LENGTH = 0x34\n  APPEND (rx)')
    script=script.replace(' flash PT_LOAD FLAGS(5);',' sender_h PT_LOAD FLAGS(5); sender_i PT_LOAD FLAGS(5); sender_j PT_LOAD FLAGS(5); sender_k PT_LOAD FLAGS(5); sender_l PT_LOAD FLAGS(5); flash PT_LOAD FLAGS(5);')
    script=script.replace('  .text : { *(.text*) }',
        '  .sender_h : { *(.text.pwn_stock17_button_short) *(.text.pwn_ota_write) } > SENDER_H :sender_h\n'
        '  .sender_i : { *(.text.pwn_stock17_button_release) } > SENDER_I :sender_i\n'
        '  .sender_j : { *(.text.pwn_stock17_app_io) } > SENDER_J :sender_j\n'
        '  .sender_k : { *(.text.runtime_anchor_port) } > SENDER_K :sender_k\n'
        '  .sender_l : { *(.text.runtime_queue_wakeup_request) } > SENDER_L :sender_l\n'
        '  .text : { *(.text*) }')
    WORK.mkdir(exist_ok=True);(WORK/'candidate.o').write_bytes(candidate);(WORK/'all-ranges.ld').write_text(script)
    command=[str(ROOT/'analysis/hid-project/tools/lld/usr/lib/llvm-21/bin/ld.lld'),'--no-undefined','--fatal-warnings','--orphan-handling=error','--sort-section=alignment','-T',str(WORK/'all-ranges.ld'),'-Map='+str(WORK/'all-ranges.map'),str(WORK/'candidate.o'),'-o',str(WORK/'diagnostic.elf')]
    subprocess.run(command,check=True,capture_output=True,text=True,timeout=60)
    data=(WORK/'diagnostic.elf').read_bytes();elf=ELFFile(io.BytesIO(data));source=ELFFile(io.BytesIO(candidate))
    with patch.object(validate_elf,'RECLAIMED_RANGES',validate_elf.RECLAIMED_RANGES+ranges):
        validation=validate_elf.validate_bytes(data);plan=reviewed_patches.from_bytes(data)
    try:validate_elf.validate_bytes(data)
    except ValueError as e:canonical_refusal=str(e);assert 'outside flash/private RAM contract' in canonical_refusal
    else:raise AssertionError('Canonical validator accepted experiment')
    qualification=json.loads((HERE/'bb6a/checks.json').read_text());symbols={s.name:s for s in elf.get_section_by_name('.symtab').iter_symbols()}
    for n in qualification['roots']+qualification['staging_exports']:assert n in symbols and symbols[n]['st_shndx']!='SHN_UNDEF'
    exports={s.name for s in source.get_section_by_name('.symtab').iter_symbols() if s['st_info']['bind']=='STB_GLOBAL' and s['st_info']['type']=='STT_FUNC'};assert exports<=symbols.keys()
    retirement=[p for p in plan['reviewed_patches'] if p['address']=='0x83a964'];assert len(retirement)==1 and retirement[0]['expected']=='3eb51549' and retirement[0]['replacement']=='ff207047'
    stubs=[p for c in contracts for p in c['required_disable_patches']];assert len(stubs)==8 and [p['replacement'] for p in stubs[-5:]]==['7047']*4+['00207047']
    protected=[(int(p['address'],16),len(bytes.fromhex(p['replacement']))) for p in stubs]+[(0x83a934,48),(0x83a964,4),(0x83a9a8,32),(0x845e2c,12)]
    placements={}
    for s in elf.iter_sections():
        if not s['sh_flags']&2 or not s['sh_size']:continue
        a,z=s['sh_addr'],s['sh_addr']+s['sh_size'];placements[s.name]=dict(start=hex(a),bytes=s['sh_size'],end_exclusive=hex(z))
        if not s['sh_flags']&1:assert all(not(a<p+n and z>p) for p,n in protected)
    end=max(int(s['end_exclusive'],16) for s in placements.values() if int(s['start'],16)>=0x8471cc);end4=(end+3)&~3
    assert {str(p):sha(p.read_bytes()) for p in canonical}==before
    receipt=dict(candidate_sha256=PIN,elf_sha256=sha(data),approved_contracts=dict(CONTRACTS),root_review_hashes=reviews,command=command,placements=placements,
        append_end_exclusive=hex(end),append_headroom_bytes=0x84a000-end4,callback_bytes_selected=sum(placements[n]['bytes'] for n in ['.callback_e','.callback_f','.callback_g']),
        sender_bytes_selected=sum(placements[n]['bytes'] for n in ['.sender_h','.sender_i','.sender_j','.sender_k','.sender_l']),roots_retained=qualification['roots'],staging_exports_retained=qualification['staging_exports'],global_function_exports_retained=len(exports),validation=validation,
        canonical_validator_refusal=canonical_refusal,canonical_sources_unchanged=before,mandatory_8_entry_patches=stubs,existing_23_patch_plan=plan['reviewed_patches'],prior_registration255_checked=True,
        no_gc_or_icf=True,caller_state36_not_allocated=True,native_adapters_added=False,serializer_invoked=False,firmware_package_written=False,canonical_packing_modified=False,release_approved=False,flash_ready=False,
        experiment_script_sha256=sha(Path(__file__).read_bytes()),linker_script_sha256=sha((WORK/'all-ranges.ld').read_bytes()))
    (WORK/'receipt.json').write_text(json.dumps(receipt,indent=2)+'\n');print(json.dumps({k:receipt[k] for k in ['elf_sha256','append_headroom_bytes','callback_bytes_selected','sender_bytes_selected','flash_ready']}))
if __name__=='__main__':main()
