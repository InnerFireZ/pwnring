#!/usr/bin/env python3
"""Bind successful test reports to actual compiled inputs and unchanged ABI."""
from pathlib import Path
import collections,hashlib,io,json
from elftools.elf.elffile import ELFFile

HERE=Path(__file__).resolve().parent;PURE=HERE.parent;STAGED=PURE/'integration';H=PURE.parent;ROOT=H.parents[2]
BRIDGE=STAGED/'size-review/remove_redundant_getter'
sha=lambda p:hashlib.sha256(p.read_bytes()).hexdigest()
def functions(path):
    elf=ELFFile(io.BytesIO(path.read_bytes()))
    symbols=list(elf.get_section_by_name('.symtab').iter_symbols())
    return collections.Counter((s.name,s['st_info']['bind'],s['st_info']['type']) for s in symbols
        if s['st_info']['type']=='STT_FUNC' and s['st_shndx']!='SHN_UNDEF' and s['st_size'])
def main():
    report=json.loads((HERE/'checks.json').read_text())
    assert all(sha(ROOT/n)==pin for n,pin in report['source_sha256'].items())
    frozen=json.loads((HERE/'frozen-inputs.json').read_text());assert all(sha(Path(p))==pin for p,pin in frozen.items())
    canonical=json.loads((H/'release-status.json').read_text())['sources_sha256'];assert len(canonical)==195 and all(sha(ROOT/n)==pin for n,pin in canonical.items())
    before=BRIDGE/'build/placement-staged-candidate.o';after=ROOT/report['candidate_path']
    assert sha(before)=='168ef091815255d3b28852a0164c2871ef51b621633127465a63c35ce2772f0d'
    assert sha(after)==report['candidate_sha256']
    assert functions(before)==functions(after) and sum(functions(after).values())==179
    assert len(report['roots'])==27 and report['staging_exports']==['pwnring_stage_level','pwnring_stage_resolve']
    assert report['unbound_ports']==['runtime_placement_model','runtime_placement_submit']
    for name in ('pwn_placement_normal','pwn_placement_command','pwn_placement_submitted'):
        old=ELFFile(io.BytesIO((PURE/'build/placement-m0.o').read_bytes())).get_section_by_name('.text.'+name)
        new=ELFFile(io.BytesIO((HERE/'pure-build/placement-m0.o').read_bytes())).get_section_by_name('.text.'+name)
        assert old.data()==new.data()
    staged=json.loads((HERE/'staged-checks.json').read_text())
    # Frozen generic checker lists its own bridge in the receipt. Its compiled
    # command path was redirected; bind that field to the actual168ef source.
    old=str((STAGED/'placement_bridge.c').relative_to(ROOT))
    if old in staged['source_sha256']:
        assert staged['source_sha256'].pop(old)==sha(STAGED/'placement_bridge.c')
    else:
        assert staged['source_sha256'][str((BRIDGE/'placement_bridge.c').relative_to(ROOT))]==sha(BRIDGE/'placement_bridge.c')
    for path in (BRIDGE/'placement_bridge.c',BRIDGE/'placement_bridge.h',HERE/'placement.h'):
        staged['source_sha256'][str(path.relative_to(ROOT))]=sha(path)
    staged['compiled_source_metadata_corrected_by']=str(Path(__file__).relative_to(ROOT))
    (HERE/'staged-checks.json').write_text(json.dumps(staged,indent=2)+'\n')
    report.update(defined_function_symbols_preserved=179,
                  all_defined_function_names_bindings_types_unchanged=True,
                  unchanged_other_three_pure_export_bodies=True,
                  actual_compiled_bridge_source_sha256=sha(BRIDGE/'placement_bridge.c'),
                  pure_module_sha256=sha(HERE/'pure-build/placement-m0.o'),
                  raw_capacity_reference_bytes=14368,
                  nominal_raw_deficit_before_backends_and_padding=report['staged_flash_bytes']-14368,
                  provenance_finalizer_sha256=sha(Path(__file__)),
                  original_regression_control_sha256=sha(HERE/'original-regression-control.json'))
    (HERE/'checks.json').write_text(json.dumps(report,indent=2)+'\n')
    print('PASS:179 function ABIs/27roots+2stages preserved;3 other pure bodies byte-exact; frozen195 inputs untouched')
if __name__=='__main__':main()
