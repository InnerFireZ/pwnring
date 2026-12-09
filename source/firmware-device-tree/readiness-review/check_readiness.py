#!/usr/bin/env python3
"""Read-only artifact/budget checks. Writes only this review directory; no image output."""
from pathlib import Path
from datetime import datetime,timezone
import hashlib,io,json,stat,struct
from elftools.elf.elffile import ELFFile
ROOT=Path(__file__).resolve().parents[3]
HERE=Path(__file__).resolve().parent
BASE=HERE.parent
sha=lambda data:hashlib.sha256(data).hexdigest()
def read_json(path):return json.loads(path.read_text())
def original(path,expected,hw,version):
    data=path.read_bytes();assert sha(data)==expected,path
    assert data[0x10:0x30].split(b'\0')[0].decode()==version
    assert data[0x30:0x50].split(b'\0')[0].decode()==hw
    assert struct.unpack_from('<III',data,4)==(len(data)-80,len(data)-80,sum(data[80:])&0xffffffff)
    assert not stat.S_IMODE(path.stat().st_mode)&0o222,path
    return {'path':str(path.relative_to(ROOT)),'sha256':expected,'bytes':len(data),'hardware':hw,'version':version,'read_only':True}
def object_check(entry):
    path=ROOT/entry['object_path'];data=path.read_bytes();assert sha(data)==entry['object_sha256']
    elf=ELFFile(io.BytesIO(data));assert elf.header['e_type']=='ET_REL'
    allocated=[]
    for section in elf.iter_sections():
        if section['sh_flags']&2:
            allocated.append({'name':section.name,'bytes':section['sh_size'],'type':section['sh_type'],'writable':bool(section['sh_flags']&1),'alignment':section['sh_addralign']})
    syms=elf.get_section_by_name('.symtab')
    undefined=sorted(s.name for s in syms.iter_symbols() if s.name and s['st_shndx']=='SHN_UNDEF')
    report={'path':str(path.relative_to(ROOT)),'sha256':sha(data),'kind':'ET_REL partial, not a firmware image','allocated_sections':allocated,'allocated_bytes':sum(s['bytes'] for s in allocated),'undefined_symbols':undefined,'undefined_count':len(undefined)}
    report['nobits_bytes']=sum(s['bytes'] for s in allocated if s['type']=='SHT_NOBITS')
    report['flash_bytes']=sum(s['bytes'] for s in allocated if s['type']!='SHT_NOBITS')
    return report

def main():
    status_path=BASE/'runtime-port/release-status.json';snapshot=status_path.read_bytes();r=json.loads(snapshot)
    pins=[original(ROOT/'firmware/original/R11C_1304/RT11C_1.00.17_251215.bin','2d0f480efde36a17bdd1896020fff2a4f2b3105da72077b1d0b9664a29aaf1c2','RT11C_V1.0','RT11C_1.00.17_251215'),original(ROOT/'firmware/original/R11C_1304/RT11C_1.00.12_250610.bin','cb9cc77ff9db034d36f302bb6b85617d36970455e6e7a7b3200917d4520e968a','RT11C_V1.0','RT11C_1.00.12_250610'),original(ROOT/'firmware/original/RT11CR_1.00.09_260424.bin','3f27c47d5ab829ad768e4f4dcfb2aa5153f36dcbb1e3defd721520920ce5a3fb','RT11CR_V1.0','RT11CR_1.00.09_260424')]
    production=object_check(r['production_preparation'])
    assert production['nobits_bytes']==600
    assert production['flash_bytes']==r['production_preparation']['flash_component_bytes']
    assert production['undefined_count']==r['production_preparation']['remaining_ports']
    assert 'runtime_private_store_port' in production['undefined_symbols']
    selected=object_check(r['selected_stock17_nonradio'])
    assert selected['flash_bytes']==r['selected_stock17_nonradio']['total_flash_component_bytes']
    assert 0x84a000-(0x825fb0+pins[0]['bytes'])==11828
    assert 0x20ec00-0x20e030==3024
    assert r['production_preparation']['private_prefix_and_state_bytes']==2124
    assert 2124+600==2724 and 3024-2724==300
    assert r['arm_layout']['runtime_state_bytes']==2108
    stale=[name for name,digest in r['sources_sha256'].items() if not (ROOT/name).is_file() or sha((ROOT/name).read_bytes())!=digest]
    ram=read_json(BASE/'ram-init-port/ram-init-checks.json')
    assert ram['all_passed'] and not ram['candidate_ownership_fully_proven'] and not ram['hardware_tested']
    official=read_json(BASE/'official-update-capture.json');download=read_json(BASE/'installed-version-download-check.json')
    assert official['sha256']==pins[0]['sha256'] and download['sha256']==pins[1]['sha256']
    assert not download['read_from_device'] and not download['full_flash_backup']
    top=read_json(BASE/'release-status.json')
    assert top['stock_hardware']=='RT11C_V1.0' and top['reserved_custom_version']=='RT11C_1.04.01_251215'
    assert top['custom_firmware_image'] is None and not top['flash_ready'] and not r['flash_ready']
    report={'checked_at_utc':datetime.now(timezone.utc).isoformat(),'scope':'Independent read-only artifacts, no device/image/approval','pins':pins,'reference_provenance':{'stock17':'Normal QRing update response captured; downloaded official reference, not installed-device backup','stock12':download['url_provenance'],'full_flash_backup':False},'runtime_receipt_sha256':sha(snapshot),'runtime_receipt_checked_at_utc':r['checked_at_utc'],'runtime_receipt_changed_during_check':status_path.read_bytes()!=snapshot,'stale_runtime_source_hashes':stale,'production_partial':production,'selected_review_comparison_partial':selected,'flash':{'stock_flash_exclusive_end':hex(0x825fb0+pins[0]['bytes']),'ceiling':hex(0x84a000),'append_bytes':11828,'production_nominal_remaining':11828-production['flash_bytes'],'complete_link_fit_proven':False,'final_alignment_branch_veneers_not_in_partial_sum':True},'ram':{'candidate_start':hex(0x20e030),'candidate_end':hex(0x20ec00),'candidate_bytes':3024,'private_prefix_state':2124,'separate_queue':600,'remaining_port_storage':300,'actual_provider_bound':False,'all_context_ownership_proven':False,'old_target_tail_bytes':664,'old_aligned_state_capacity':656,'new_state_address_inside_old_stock_bss':True},'stack':{'partial_abi_sp_callee_saved_redzone_checks':'Pass in selected45 cases, not an end-to-end stack bound','runtime_stack_usage_artifacts':sorted(str(p.relative_to(ROOT)) for p in (BASE/'runtime-port').rglob('*.su')),'final_stack_irq_nesting_headroom_proven':False},'updater_recovery':{'original_files_pinned_read_only':True,'custom_image_created':False,'original_sha_proves_only_source_integrity_not_future_reachability':True,'stock_uart_ota_ports_still_unbound':all(n in production['undefined_symbols'] for n in ['runtime_stock_uart','runtime_stock_ota']),'independent_physical_recovery_verified':False},'release_ready':False}
    (HERE/'artifact-checks.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps({'production_flash':production['flash_bytes'],'production_unbound':production['undefined_count'],'nominal_flash_remaining':report['flash']['production_nominal_remaining'],'remaining_ram':300,'stale_sources':stale,'receipt_changed':report['runtime_receipt_changed_during_check'],'release_ready':False},indent=2))
if __name__=='__main__':main()
