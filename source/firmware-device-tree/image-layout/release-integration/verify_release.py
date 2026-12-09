#!/usr/bin/env python3
"""Check current release evidence; consistent fixtures never grant approval."""
from pathlib import Path
import hashlib,io,json,re,subprocess,sys,tempfile
from elftools.common.exceptions import ELFError
from elftools.elf.elffile import ELFFile

HERE=Path(__file__).resolve().parent
LAYOUT=HERE.parent
sys.path.insert(0,str(LAYOUT))
import link_current,metadata
from validate_elf import validate_bytes, RECLAIMED_RANGES
ROOT=metadata.ROOT
HARDWARE='RT11C_V1.0'
SOURCE='RT11C_1.00.12_250610'
TARGET='RT11C_1.04.01_251215'
RECEIPT=LAYOUT.parent/'runtime-port/release-status.json'
ROLES={'object','elf','package'}

def require(condition,reason):
    if not condition:raise ValueError(reason)

def digest(data):return hashlib.sha256(data).hexdigest()

def undefined(data):
    try:
        elf=ELFFile(io.BytesIO(data));table=elf.get_section_by_name('.symtab')
        require(table is not None,'Missing object symbol table')
        return sorted(s.name for s in table.iter_symbols() if s.name and s['st_shndx'] in ('SHN_UNDEF','SHN_COMMON'))
    except ELFError as error:raise ValueError('Malformed object: '+str(error)) from error

def android_parse(data):
    """Use the real Android parser, in a temporary host JVM directory."""
    with tempfile.TemporaryDirectory(prefix='r11c-release-parser-',dir='/tmp') as directory:
        d=Path(directory);package=d/'temporary-input.bin';package.write_bytes(data)
        helper=d/'ReleaseParserCheck.java'
        helper.write_text('''import java.nio.file.*;import com.bako.ringlab.FirmwareImage;
public class ReleaseParserCheck {public static void main(String[]args)throws Exception {
 FirmwareImage image=FirmwareImage.parse(Files.readAllBytes(Paths.get(args[0])));
 if(!image.hardware.equals(args[1])||!image.version.equals(args[2])||!image.applicationCrcPresent)
  throw new AssertionError("Package identity/application CRC differs");
 System.out.println(image.isApprovedFor(args[1],args[3]));
}}''')
        source=d/'FirmwareImage.java'
        source_bytes=(ROOT/'android/src/com/bako/ringlab/FirmwareImage.java').read_bytes()
        source.write_bytes(source_bytes)
        subprocess.run(['javac','--release','8','-d',str(d),str(helper),str(source)],check=True,capture_output=True,timeout=30)
        result=subprocess.run(['java','-cp',str(d),'ReleaseParserCheck',str(package),HARDWARE,TARGET,SOURCE],check=True,capture_output=True,text=True,timeout=30)
        require(result.stdout.strip() in ('true','false'),'Unexpected parser result')
        return {'identity_bounds_crc_checked':True,'android_hash_allowlisted':result.stdout.strip()=='true',
                'parser_source_sha256':digest(source_bytes)}

def check_artifacts(object_data,elf_data,package_data):
    """Serialization/coherence only; a tiny synthetic runtime can also pass this."""
    require(not undefined(object_data),'Runtime object has undefined/common symbols')
    validation=validate_bytes(elf_data)
    with tempfile.TemporaryDirectory(prefix='r11c-release-relink-',dir='/tmp') as directory:
        d=Path(directory);source=d/'input.o';output=d/'linked.elf';source.write_bytes(object_data)
        link_current.link(source,output)
        require(output.read_bytes()==elf_data,'ELF does not reproduce from supplied object/current linker')
    from assemble_current import assemble
    expected,assembly=assemble(elf_data)
    require(expected==package_data,'Package does not exactly match checked ELF/patches/metadata')
    parsed=android_parse(package_data)
    return {'artifact_serialization_consistent':True,'elf_sha256':validation['elf_sha256'],
            'package_sha256':digest(package_data),'package_parser':parsed,
            'complete_activation_manifest':assembly.get('complete_activation_manifest') is True,
            'installation_approval_granted':False,'flash_ready':False}

def current_evidence():
    raw=RECEIPT.read_bytes();receipt=json.loads(raw);production=receipt['production_preparation']
    data=(ROOT/production['object_path']).read_bytes();missing=undefined(data)
    mismatches=[]
    for name,expected in receipt['sources_sha256'].items():
        path=ROOT/name
        if not path.is_file() or digest(path.read_bytes())!=expected:mismatches.append(name)
    object_hash=digest(data)
    object_matches=object_hash==production['object_sha256']==production['final_object_regressions']['source_object_sha256']
    android=ROOT/'android/src/com/bako/ringlab'
    evidence={'receipt_sha256':digest(raw),'object_path':production['object_path'],'object_sha256':object_hash,
              'object_matches_receipt':object_matches,'source_receipt_mismatches':mismatches,'undefined_symbols':missing,
              'service_installation_hook':production['required_service_installation_hook'],
              'service_installation_standalone_passed':sum(case.get('passed') is True for case in production['service_installation_checks']['cases']),
              'service_installation_final_passed':sum(case.get('passed') is True for case in production['final_object_regressions']['services_installation']['cases']),
              'raw_flash_bytes':production['flash_component_bytes'],'append_capacity':0x84a000-0x8471cc,
              'reclaimed_capacity':sum(end-start for start,end,_ in RECLAIMED_RANGES),
              'capacity_sum_is_placement_proof':False,
              'private_reserved_bytes':production['private_total_bytes'],'private_capacity':0x20ec00-0x20e030,
              'android_source_sha256':{name:digest((android/name).read_bytes()) for name in ('FirmwareImage.java','FirmwareCatalog.java','FirmwareActivity.java','FirmwareTransfer.java')}}
    blockers=[]
    import reviewed_patches
    hook=production['required_service_installation_hook']
    expected=(int(hook['call_site'],16),hook['original_bytes'],hook['replacement'])
    if expected not in reviewed_patches.CALLS:blockers.append('Qualified service-installation hook is missing from the reviewed patch plan')
    if evidence['service_installation_standalone_passed']!=6 or evidence['service_installation_final_passed']!=6:blockers.append('Service-installation qualification cases are incomplete')
    if not object_matches:blockers.append('Production object/final-object regression hashes differ')
    if mismatches:blockers.append('Runtime source receipts are stale')
    if missing:blockers.append('Unresolved production ports: '+', '.join(missing))
    if missing!=sorted(production['arm_partial']['unbound_symbols']):blockers.append('Receipt undefined-symbol list differs from actual object')
    if evidence['raw_flash_bytes']>evidence['append_capacity']+evidence['reclaimed_capacity']:blockers.append('Raw production flash exceeds reviewed append and reclaim capacity before final link')
    if evidence['private_reserved_bytes']>evidence['private_capacity']:blockers.append('Private RAM reservation exceeds permitted span')
    return evidence,blockers

def integration_blockers():
    # This is a current-contract audit, not an authority to approve a later release.
    return [
        'Current patch plan includes the qualified cold-boot service-registration adapter, physical button hooks and retired features, but UART producer/source adapters and subscription publishing, lifecycle/stack-ready and pairable-completion producers remain uninstalled; see INTEGRATION-GAPS.md',
        'Current receipts do not qualify the stock12-to-stock17-based-custom transition; declared versions are not that proof',
    ]

def verify_manifest(manifest):
    require(isinstance(manifest,dict) and set(manifest)=={'hardware','source_version','target_version','artifacts'},'Manifest requires only exact identity/source/target and artifact records')
    require((manifest['hardware'],manifest['source_version'],manifest['target_version'])==(HARDWARE,SOURCE,TARGET),'Wrong current stock12-to-custom release binding')
    require(isinstance(manifest['artifacts'],dict) and set(manifest['artifacts'])==ROLES,'Manifest requires object, ELF and package records')
    artifacts={}
    for role,record in manifest['artifacts'].items():
        require(isinstance(record,dict) and set(record)=={'path','sha256'},'Each artifact needs path and SHA-256')
        require(isinstance(record['path'],str) and isinstance(record['sha256'],str) and re.fullmatch('[0-9a-f]{64}',record['sha256']),'Malformed artifact path/SHA-256')
        data=Path(record['path']).read_bytes()
        require(digest(data)==record['sha256'],'Artifact hash mismatch: '+role)
        artifacts[role]=data
    evidence,blockers=current_evidence()
    if digest(artifacts['object'])!=evidence['object_sha256']:blockers.append('Manifest object is not the actual production object')
    checked=check_artifacts(artifacts['object'],artifacts['elf'],artifacts['package'])
    if not checked['complete_activation_manifest']:blockers.append('Serializer explicitly reports an incomplete activation manifest')
    if not checked['package_parser']['android_hash_allowlisted']:blockers.append('Package has no exact reviewed Android hardware/source/target/hash binding')
    blockers.extend(integration_blockers())
    return {'production_evidence':evidence,'artifact_checks':checked,'blockers':blockers,
            'evidence_complete':not blockers,'installation_approval_granted':False,'flash_ready':False}

def current_report():
    evidence,blockers=current_evidence()
    blockers.extend(['No complete production ELF/package supplied for reproducible link, exact assembly and Android parser checks',*integration_blockers()])
    return {'production_evidence':evidence,'blockers':blockers,'evidence_complete':False,
            'installation_approval_granted':False,'flash_ready':False}

if __name__=='__main__':
    if len(sys.argv)>2:raise SystemExit('Usage: /usr/bin/python3.13 verify_release.py [MANIFEST.json]')
    try:
        result=verify_manifest(json.loads(Path(sys.argv[1]).read_text())) if len(sys.argv)==2 else current_report()
        print(json.dumps(result,indent=2))
        raise SystemExit(0 if result['evidence_complete'] else 1)
    except (OSError,ValueError,subprocess.SubprocessError) as error:
        print(json.dumps({'error':str(error),'installation_approval_granted':False,'flash_ready':False}),file=sys.stderr)
        raise SystemExit(1)
