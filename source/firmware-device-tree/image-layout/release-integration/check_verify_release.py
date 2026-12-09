#!/usr/bin/env python3
"""Real parser/relink fixture acceptance remains explicitly unapproved."""
from pathlib import Path
import copy,hashlib,json,shutil,struct,subprocess,tempfile
import verify_release as release
import assemble_current,link_current,reviewed_patches
from check_link_current import ASSEMBLY

HERE=Path(__file__).resolve().parent

def main():
    rejected=[]
    before=release.metadata.STOCK.read_bytes()
    evidence,production_blocks=release.current_evidence()
    production_path=release.ROOT/evidence['object_path'];production_before=production_path.read_bytes()
    assert evidence['object_matches_receipt']
    assert ('Runtime source receipts are stale' in production_blocks)==bool(evidence['source_receipt_mismatches'])
    assert evidence['service_installation_hook']['replacement']=='pwn_stock17_services_initialize'
    assert evidence['service_installation_standalone_passed']==evidence['service_installation_final_passed']==6
    assert evidence['undefined_symbols']==release.undefined(production_before)
    incomplete=(release.LAYOUT/'trajectory-baseline-dec9.o').read_bytes()
    assert release.digest(incomplete)=='dec9b89ba59d6283541c2167377a7af7b9de93c33d7cd76a40f22185672435a2'
    assert release.undefined(incomplete)==['runtime_notify','sec_port_apply_pairable']
    def reject(name,action,reason=''):
        try:action()
        except (ValueError,OSError,subprocess.SubprocessError) as error:
            assert reason in str(error),(name,str(error),reason)
            rejected.append(name)
        else:raise AssertionError('Accepted '+name)
    with tempfile.TemporaryDirectory(prefix='r11c-release-evidence-',dir='/tmp') as directory:
        d=Path(directory);source=d/'fixture.s';obj=d/'fixture.o';elf=d/'fixture.elf';package=d/'fixture.bin'
        extra='\n.section .text,"ax",%progbits\n'
        for name in sorted({name for _,_,name in reviewed_patches.CALLS}-{'pwn_stock17_ram_initialize'}):
            extra+=f'.global {name}\n.type {name},%function\n.thumb_func\n{name}:\n bx lr\n.size {name},.-{name}\n'
        source.write_text(ASSEMBLY+extra)
        subprocess.run([shutil.which('clang'),'--target=arm-none-eabi','-mcpu=cortex-m0plus','-mthumb','-c',str(source),'-o',str(obj)],check=True,capture_output=True,timeout=30)
        link_current.link(obj,elf)
        image,assembly=assemble_current.assemble(elf.read_bytes());package.write_bytes(image)
        checked=release.check_artifacts(obj.read_bytes(),elf.read_bytes(),image)
        assert checked['artifact_serialization_consistent'] and checked['package_parser']['identity_bounds_crc_checked']
        assert not checked['complete_activation_manifest'] and not checked['installation_approval_granted'] and not checked['flash_ready']
        assert not checked['package_parser']['android_hash_allowlisted']
        manifest={'hardware':release.HARDWARE,'source_version':release.SOURCE,'target_version':release.TARGET,
                  'artifacts':{role:{'path':str(path),'sha256':release.digest(path.read_bytes())} for role,path in [('object',obj),('elf',elf),('package',package)]}}
        verified=release.verify_manifest(manifest)
        assert evidence['append_capacity']==11828 and evidence['reclaimed_capacity']==1888
        assert evidence['capacity_sum_is_placement_proof'] is False
        assert verified['artifact_checks']['artifact_serialization_consistent']
        assert not verified['evidence_complete'] and not verified['installation_approval_granted'] and not verified['flash_ready']
        assert any('not the actual production object' in reason for reason in verified['blockers'])
        assert any('incomplete activation' in reason for reason in verified['blockers'])
        assert any('stock12-to-stock17' in reason for reason in verified['blockers'])
        assert any('qualified cold-boot service-registration adapter' in reason and 'UART producer' in reason for reason in verified['blockers'])
        for key,value in [('hardware','RT11CR_V1.0'),('source_version','RT11C_1.00.17_251215'),('target_version','RT11C_1.04.02_251215')]:
            bad=copy.deepcopy(manifest);bad[key]=value
            reject('wrong_'+key,lambda bad=bad:release.verify_manifest(bad),'binding')
        reject('extra_approval_flag',lambda:release.verify_manifest({**manifest,'approved':True}),'Manifest requires only')
        reject('missing_artifacts',lambda:release.verify_manifest({**manifest,'artifacts':{}}),'requires object')
        bad=copy.deepcopy(manifest);bad['artifacts']['package']['sha256']='0'*64
        reject('artifact_hash',lambda:release.verify_manifest(bad),'hash mismatch')
        bad=copy.deepcopy(manifest);bad['artifacts']['elf']['path']=None
        reject('artifact_path',lambda:release.verify_manifest(bad),'Malformed artifact')
        bad=copy.deepcopy(manifest);bad['artifacts']['elf']['sha256']='bad'
        reject('malformed_digest',lambda:release.verify_manifest(bad),'Malformed artifact')
        reject('unresolved_input',lambda:release.check_artifacts(incomplete,elf.read_bytes(),image),'undefined/common')
        other_source=d/'other.s';other=d/'other.o';other_source.write_text(ASSEMBLY+extra+'\n.section .rodata,"a",%progbits\n.word 0x11223344\n')
        subprocess.run([shutil.which('clang'),'--target=arm-none-eabi','-mcpu=cortex-m0plus','-mthumb','-c',str(other_source),'-o',str(other)],check=True,capture_output=True,timeout=30)
        reject('object_elf_binding',lambda:release.check_artifacts(other.read_bytes(),elf.read_bytes(),image),'does not reproduce')
        bad=bytearray(image);bad[-1]^=1
        reject('elf_package_binding',lambda:release.check_artifacts(obj.read_bytes(),elf.read_bytes(),bytes(bad)),'does not exactly match')
        reject('package_bounds',lambda:release.android_parse(image[:-4]))
        bad=bytearray(image);bad[0x30]=ord('Q')
        reject('package_identity',lambda:release.android_parse(bytes(bad)))
        bad=bytearray(image);bad[0x500]^=1;struct.pack_into('<I',bad,12,sum(bad[80:])&0xffffffff)
        reject('application_crc_with_valid_outer_sum',lambda:release.android_parse(bytes(bad)))
        bad=bytearray(image);bad[0x16]=ord('2')
        reject('wrong_target_version',lambda:release.android_parse(bytes(bad)))
    assert release.metadata.STOCK.read_bytes()==before and production_path.read_bytes()==production_before
    result={'temporary_fixture_serialization_checks_passed':True,'actual_android_parser_used':True,
            'fixture_manifest_never_approved':True,'rejected_cases':rejected,
            'production_evidence':evidence,'production_blockers':production_blocks,
            'temporary_fixtures_removed':True,'installation_approval_granted':False,'flash_ready':False}
    (HERE/'evidence-checks.json').write_text(json.dumps(result,indent=2)+'\n')
    (HERE/'current-evidence.json').write_text(json.dumps(release.current_report(),indent=2)+'\n')
    print(json.dumps({'fixture_serialization':'passed','real_android_parser':'passed','rejected_cases':len(rejected),
                      'production_undefined':evidence['undefined_symbols'],'approval_granted':False,'flash_ready':False}))

if __name__=='__main__':main()
