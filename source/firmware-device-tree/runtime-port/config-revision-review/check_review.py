#!/usr/bin/env python3
"""Three bounded source checks; host witnesses and existing object only."""
from pathlib import Path
import hashlib,io,json,subprocess,tempfile
from elftools.elf.elffile import ELFFile
from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB,CS_MODE_MCLASS
HERE=Path(__file__).resolve().parent;BASE=HERE.parents[1];ROOT=BASE.parents[1]
CORE=BASE/'display-transport-port/model-producer-review/config-revision-core'
sha=lambda p:hashlib.sha256(p.read_bytes()).hexdigest()
def main():
    checkpoint=json.loads((CORE/'checkpoint.json').read_text())
    drift={n:dict(checkpoint=v,current=sha(CORE/n)) for n,v in checkpoint['files'].items() if sha(CORE/n)!=v}
    # The compile command log is not consumed by the core/checker. Record its
    # preexisting drift; never accept changed source, object or test evidence.
    assert set(drift)<=set(['commands.json']),drift
    before={str(CORE/n):sha(CORE/n) for n in checkpoint['files']}
    source=(CORE/'config_revision.c').read_text();assert ':: "memory"' in source and '"msr primask, %0" :: "r"(prior) : "memory"' in source
    args=['/usr/bin/clang','-std=c11','-O1','-g','-Wall','-Wextra','-Werror','-fsanitize=address,undefined','-DPWNRING_CONFIG_REV_HOST','-I',str(CORE),str(CORE/'config_revision.c'),str(HERE/'review_cases.c')]
    with tempfile.TemporaryDirectory(prefix='pwn-independent-cfg-',dir='/tmp') as d:
        invocation=[*args,'-o',str(Path(d)/'review')];subprocess.run(invocation,check=True,capture_output=True,text=True)
        result=subprocess.run([invocation[-1]],check=True,capture_output=True,text=True).stdout.strip()
    obj=CORE/'build/config-revision-m0.o';assert sha(obj)=='411e2576a319cfe58b6ab56101edefbc5bac0085dbaf4510efdff1aaf222c7b9'
    elf=ELFFile(io.BytesIO(obj.read_bytes()));decoder=Cs(CS_ARCH_ARM,CS_MODE_THUMB|CS_MODE_MCLASS);functions={}
    for symbol in elf.get_section_by_name('.symtab').iter_symbols():
        if symbol['st_info']['type']!='STT_FUNC' or not symbol['st_size']:continue
        section=elf.get_section(symbol['st_shndx']);offset=(symbol['st_value']&~1)-section['sh_addr'];ins=list(decoder.disasm(section.data()[offset:offset+symbol['st_size']],0))
        functions[symbol.name]=[dict(offset=hex(i.address),mnemonic=i.mnemonic,operands=i.op_str) for i in ins]
    assert len(functions)==5
    for name,rows in functions.items():
        if name=='pwn_cfg_read_valid':assert sum(r['mnemonic']=='bl' for r in rows)==1;continue
        assert sum(r['mnemonic']=='mrs' and 'primask' in r['operands'] for r in rows)==1
        assert sum(r['mnemonic']=='cpsid' for r in rows)==1 and sum(r['mnemonic']=='msr' and 'primask' in r['operands'] for r in rows)==1
    begin=functions['pwn_cfg_write_begin'];restore=next(i for i,r in enumerate(begin) if r['mnemonic']=='msr')
    stores=[i for i,r in enumerate(begin) if r['mnemonic'].startswith('str') and '[r1' in r['operands']];assert len(stores)==3 and min(stores)>restore
    pins=json.loads((BASE/'runtime-port/release-status.json').read_text())['sources_sha256'];assert len(pins)==195 and all(sha(ROOT/n)==v for n,v in pins.items())
    assert all(sha(Path(p))==v for p,v in before.items())
    report=dict(review_checks=3,host_sanitizers=result,compile_command=invocation,completion_permutations=48,
        early_intent_vs_fresh_read_witness=True,read_valid_point_in_time_not_return_time_witness=True,
        source_compiler_memory_clobbers_present=True,compiled_primask_sequences=functions,private_handle_stores_after_restore=True,
        author_sources_objects_receipts_unchanged=before,preexisting_command_log_checkpoint_drift=drift,canonical195_inputs_unchanged=True,must_fix_findings=[],
        caller_contracts=['privileged single-core maskable contexts; no nPRIV/NMI/DMA/external-mutation exclusion',
            'aligned disjoint state/private writer handles; genuine cold initialization',
            'bracket entire actual writer, including nested work;16issued per nonquiescent batch',
            'early event is intent; fresh committed read then copy/revalidate',
            'validation linearizes at protected sample, not return/publication; retain handoff ownership'],
        no_new_target_link_or_packing=True,no_allocation_or_provider=True,native_hooks_qualified=False,
        checker_sha256=sha(Path(__file__)),fixture_sha256=sha(HERE/'review_cases.c'),flash_ready=False)
    (HERE/'checks.json').write_text(json.dumps(report,indent=2)+'\n');print(result);print('PASS3 bounded checks;no must-fix defect under required contracts;author unchanged')
if __name__=='__main__':main()
