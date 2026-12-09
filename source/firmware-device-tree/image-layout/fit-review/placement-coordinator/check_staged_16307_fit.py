#!/usr/bin/env python3
"""Measure exact staged integration; never resolve the two unbound display ports."""
from pathlib import Path
import hashlib,io,json,subprocess,sys
from elftools.elf.elffile import ELFFile
HERE=Path(__file__).resolve().parent;LAYOUT=HERE.parents[1];ROOT=LAYOUT.parents[2];WORK=HERE/'staged-16307'
PIN='16307e88e2d6d716d4612d4c3df38e202f1b87d6d2e91d5b34d4254a3b85a4fd'
def sha(b):return hashlib.sha256(b).hexdigest()
def main():
    upstream=LAYOUT.parent/'runtime-port/placement-binding/integration'
    source=WORK if (WORK/'checks.json').exists() and (WORK/'candidate.o').exists() else upstream
    r=json.loads((source/'checks.json').read_text())
    candidate=(source/'candidate.o').read_bytes() if source==WORK else (ROOT/r['candidate_path']).read_bytes()
    assert sha(candidate)==PIN==r['candidate_sha256']
    baseline=json.loads((HERE/'all-ranges-bb6a/receipt.json').read_text())
    assert baseline['candidate_sha256']=='bb6a7589389874eca684e035f79edd439e59fa09d9b218235d66b5083410b256' and baseline['append_headroom_bytes']==300
    for path,pin in baseline['canonical_sources_unchanged'].items():assert sha(Path(path).read_bytes())==pin
    WORK.mkdir(exist_ok=True)
    for path,pin in r['source_sha256'].items():
        p=WORK/Path(path).name if source==WORK else ROOT/path
        assert sha(p.read_bytes())==pin,path
        if source!=WORK:(WORK/p.name).write_bytes(p.read_bytes())
    for name in ['checks.json','commands.json']:(WORK/name).write_bytes((source/name).read_bytes())
    (WORK/'candidate.o').write_bytes(candidate)
    elf=ELFFile(io.BytesIO(candidate));assert elf['e_type']=='ET_REL'
    symbols={s.name:s for s in elf.get_section_by_name('.symtab').iter_symbols()}
    undefined=sorted(n for n,s in symbols.items() if n and s['st_shndx']=='SHN_UNDEF')
    assert undefined==['runtime_placement_model','runtime_placement_submit']==sorted(r['unbound_ports'])
    new_exports=['pwn_placement_normal','pwn_placement_command','pwn_placement_prepare','pwn_placement_submitted','pwn_placement_request','pwn_placement_poll','pwn_placement_preempt','pwn_placement_invalidate']
    for n in r['roots']+r['staging_exports']+new_exports:assert n in symbols and symbols[n]['st_shndx']!='SHN_UNDEF'
    writable=[s for s in elf.iter_sections() if s['sh_flags']&3==3 and s['sh_size']]
    assert len(writable)==1 and writable[0].name=='.bss.pwn_event_queue' and writable[0]['sh_type']=='SHT_NOBITS' and writable[0]['sh_size']==600
    flash=sum(s['sh_size'] for s in elf.iter_sections() if s['sh_flags']&2 and not s['sh_flags']&1 and s['sh_type']!='SHT_NOBITS');assert flash==14787==r['flash_bytes']
    sys.path.insert(0,str(LAYOUT));import validate_elf
    raw_allowance=validate_elf.FLASH_END-validate_elf.APPEND_START+sum(z-a for a,z,_ in validate_elf.RECLAIMED_RANGES)
    for kind,pin in baseline['approved_contracts'].items():
        file=LAYOUT.parent/f'legacy-hid-retirement/{kind}-reclaim-review/{kind}-contract.json'
        assert sha(file.read_bytes())==pin;raw_allowance+=json.loads(file.read_text())['raw_capacity_bytes']
    assert raw_allowance==14368 and flash-raw_allowance==419
    link_script=(HERE/'all-ranges-bb6a/all-ranges.ld').read_bytes();assert sha(link_script)==baseline['linker_script_sha256'];(WORK/'all-ranges.ld').write_bytes(link_script)
    command=[str(ROOT/'analysis/hid-project/tools/lld/usr/lib/llvm-21/bin/ld.lld'),'--no-undefined','--fatal-warnings','--orphan-handling=error','--sort-section=alignment','-T',str(WORK/'all-ranges.ld'),'-Map='+str(WORK/'failed-link.map'),str(WORK/'candidate.o'),'-o',str(WORK/'must-not-exist.elf')]
    result=subprocess.run(command,capture_output=True,text=True,timeout=60)
    assert result.returncode!=0 and all('undefined symbol: '+n in result.stderr for n in undefined)
    assert not (WORK/'must-not-exist.elf').exists()
    for path,pin in baseline['canonical_sources_unchanged'].items():assert sha(Path(path).read_bytes())==pin
    costs={s.name:s['sh_size'] for s in elf.iter_sections() if s['sh_flags']&2 and s['sh_size'] and s.name in ['.text.exit_mode','.text.qring_runtime_dispatch','.text.pwn_placement_request','.text.pwn_placement_poll','.text.pwn_placement_preempt','.text.pwn_placement_invalidate']}
    receipt=dict(candidate_sha256=PIN,source_receipt_sha256=sha((source/'checks.json').read_bytes()),flash_bytes=flash,pure_bb6a_flash_bytes=14053,staged_bridge_and_core_delta_bytes=flash-14053,new_flash_vs_canonical=flash-13419,
        prior_actual_bb6a_headroom=300,raw_shortfall_before_unbound_port_bodies=flash-14053-300,
        nominal_total_raw_allowance=raw_allowance,absolute_raw_capacity_shortfall_before_backend_bytes=flash-raw_allowance,
        explicit_unbound_ports=undefined,production_roots_retained=r['roots'],staging_exports_retained=r['staging_exports'],new_placement_exports_retained=new_exports,
        writable_sections=[dict(name=s.name,bytes=s['sh_size']) for s in writable],staged_storage=r['storage'],notable_function_section_bytes=costs,
        command=command,strict_executable_link_rejected=True,link_stderr=result.stderr,no_executable_created=True,undefined_substitutions=False,
        canonical_sources_unchanged=baseline['canonical_sources_unchanged'],input_et_rel=True,whole_firmware_or_native_backend_proven=False,
        no_driver_implementation=True,canonical_changes=False,serializer_invoked=False,firmware_package_written=False,release_approved=False,flash_ready=False,
        review_script_sha256=sha(Path(__file__).read_bytes()),frozen_sources=r['source_sha256'])
    (WORK/'fit.json').write_text(json.dumps(receipt,indent=2)+'\n')
    print(json.dumps({k:receipt[k] for k in ['candidate_sha256','flash_bytes','staged_bridge_and_core_delta_bytes','raw_shortfall_before_unbound_port_bodies','explicit_unbound_ports','link_stderr','flash_ready']}))
if __name__=='__main__':main()
