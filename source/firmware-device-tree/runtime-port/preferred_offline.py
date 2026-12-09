"""Select the fully checked current-ring build without granting activation approval."""
import copy,hashlib,importlib.util,json,shutil,sys,tempfile
from pathlib import Path
HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
BASELINE_PIN='dec9b89ba59d6283541c2167377a7af7b9de93c33d7cd76a40f22185672435a2'
PREFERRED_PIN='64e090b50153fba75b661223cd2564c185d3a25eb7fe5c37b653edeb8898c02b'
PACKED_PIN='bf578f45e90fce963f844ae8344f2b306554ade8eb62bfd4b23457d956d744db'
def sha(path):return hashlib.sha256(path.read_bytes()).hexdigest()

def adopt(baseline):
 from qualify_menu_candidate import qualify_menu
 from integrated_boot_check import check_retired_keyboard_boot
 from qualify_input_providers import module
 p=module('preferred_runtime_tools',HERE/'prepare.py')
 inventory=[path for path in HERE.iterdir() if path.suffix in ('.c','.h','.py')]
 for folder in ('notify-binding','pairable-binding','menu-binding'):
  inventory += [path for path in (HERE/folder).iterdir() if path.suffix in ('.c','.h','.py')]
 started_inputs={str(path.relative_to(ROOT)):sha(path) for path in inventory}
 production=HERE/'build/r11c-runtime-production-prep-m0.o'
 frozen=HERE/'build/r11c-runtime-production-dec9.o';assert sha(frozen)==BASELINE_PIN
 baseline_receipt=HERE/'build/dec9-source-release-status.json';baseline_receipt.write_text(json.dumps(baseline,indent=2)+'\n')
 qualified=qualify_menu(baseline_receipt=baseline_receipt)
 candidate=ROOT/qualified['candidate_object_path'];assert sha(candidate)==qualified['candidate_object_sha256']==PREFERRED_PIN
 assert len(qualified['roots'])==27 and qualified['staging_exports']==['pwnring_stage_level','pwnring_stage_resolve']
 assert qualified['audit']['unbound_symbols']==[] and qualified['flash_component_bytes']==13419
 layout=HERE.parent/'image-layout';placement_path=layout/'menu-heart-candidate-placement.json';placement=json.loads(placement_path.read_text())
 packed=Path(placement['offline_elf_path']);assert sha(packed)==placement['elf_sha256']==PACKED_PIN
 assert placement['object_sha256']==PREFERRED_PIN and placement['strict_final_link_passed']
 assert not placement['undefined_substitutions'] and not placement['extra_gc_or_icf'] and not placement['undefined_symbols']
 assert placement['input_flash_bytes_retained']==13419 and placement['append_headroom_bytes']==292
 assert placement['production_roots_retained']==qualified['roots'] and placement['staging_exports_retained']==qualified['staging_exports']
 sys.path.insert(0,str(layout));spec=importlib.util.spec_from_file_location('preferred_elf_validator',layout/'validate_elf.py');validator=importlib.util.module_from_spec(spec);spec.loader.exec_module(validator)
 validation=validator.validate(packed);assert validation['elf_sha256']==PACKED_PIN and validation['input_layout_valid']
 with tempfile.TemporaryDirectory(prefix='pwn-preferred-offline-',dir='/tmp') as directory:
  temp=Path(directory)
  packed_boot=check_retired_keyboard_boot(p.run,p.LLD,candidate,temp,ROOT,packed)
  assert packed_boot['actual_packed_executable'] and packed_boot['executable_sha256']==PACKED_PIN
  notify_host=check_notify_host(p.run,shutil.which('clang'),temp,p.SDK)
 (candidate.parent/'packed-keyboard-boot-checks.json').write_text(json.dumps(packed_boot,indent=2)+'\n')
 report=copy.deepcopy(baseline);current=report['production_preparation']
 current.update({'preferred_offline_build':True,'object_path':str(production.relative_to(ROOT)),'object_sha256':PREFERRED_PIN,
  'arm_partial':qualified['audit'],'remaining_ports':0,'link_roots':qualified['roots'],'required_staging_exports':qualified['staging_exports'],
  'flash_component_bytes':13419,'remaining_before_other_bindings_bytes':11828-13419,
  'button_private_bytes':16,'tail_alignment_bytes':2,'private_total_bytes':2824,'remaining_private_bytes':200,
  'final_object_regressions':{'source_object_sha256':PREFERRED_PIN,**qualified['final_object_checks'],'packed_keyboard_boot':packed_boot,'notify_host_sanitizers':notify_host},
  'offline_final_link_and_fit_verified':True,'offline_packed_elf':{'path':str(packed),'sha256':PACKED_PIN,'strict_validation':validation,'append_headroom_bytes':292,'placement_receipt_sha256':sha(placement_path)},
  'physical_input_source_selected':True,'notification_provider_selected':True,'notification_publisher_installed':False,
  'pairable_submission_provider_selected':True,'pairable_completion_installed':False,
  'heart_menu_removed_in_offline_candidate':True,'manual_heart_requests_refused_in_offline_candidate':True,
  'activation_gates':{'uart_subscription_source_origin_and_publisher_qualified':False,'uart_app_serialization_through_native_copy_qualified':False,
    'native_lifecycle_source_epoch_qualified':False,'native_stack_ready_and_activation_qualified':False,'genuine_pairable_completion_qualified':False,
    'loader_transition_qualified':False,'hardware_activation_verified':False,'install_approved':False},
  'hardware_activated':False,'flash_ready':False})
 current['frozen_dec9_baseline']={'object_path':str(frozen.relative_to(ROOT)),'object_sha256':BASELINE_PIN,'source_receipt_path':str(baseline_receipt.relative_to(ROOT)),'source_receipt_sha256':sha(baseline_receipt)}
 report['preferred_offline_object_sha256']=PREFERRED_PIN
 tracked=[Path(__file__),HERE/'qualify_input_providers.py',HERE/'qualify_menu_candidate.py',HERE/'menu_final_check.py',HERE/'stock17_button_check.py',HERE/'pairable_final_check.py',HERE/'retired_keyboard_boot_check.py',HERE/'BUTTON-BINDINGS.md',HERE/'RETIRED-KEYBOARD-BOOT.md',HERE/'check_fit_accounting.py',packed,placement_path]
 tracked += [ROOT/name for name in qualified['sources_sha256']]
 for folder in ('notify-binding','pairable-binding','menu-binding'):
  tracked += [p for p in (HERE/folder).iterdir() if p.suffix in ('.c','.h','.py')]
 tracked += [HERE.parent/'display-transport-port'/n for n in ('uart_notify_state.c','uart_notify_state.h')]
 tracked += [layout/n for n in ('current-ring.ld','link_current.py','validate_elf.py','metadata.py','reviewed_patches.py','assemble_current.py')]
 tracked += [HERE.parent/'pulse-removal-review'/n for n in ('heart-identity-checks.json','menu-check.py')]
 report['sources_sha256'].update({str(path.relative_to(ROOT)):sha(path) for path in tracked})
 report['sources_sha256'].update(qualified['final_object_checks']['menu_batch_sources_sha256'])
 report['sources_sha256'].update(started_inputs)
 assert all(sha(ROOT/name)==digest for name,digest in report['sources_sha256'].items())
 assert sha(frozen)==BASELINE_PIN and sha(candidate)==PREFERRED_PIN and sha(packed)==PACKED_PIN
 production.write_bytes(candidate.read_bytes());assert sha(production)==PREFERRED_PIN
 return report

def check_notify_host(run,compiler,temp,sdk):
 folder=HERE/'notify-binding';metadata=HERE.parent/'display-transport-port/uart_notify_state.c'
 flags=[compiler,'-std=c11','-Wall','-Wextra','-Werror','-g','-O1','-fsanitize=address,undefined','-DPWNRING_SELECT_STOCK17_GATT_ABI']
 flags += [x for path in (HERE,ROOT/'firmware/mods',HERE.parent/'no-display-security',sdk) for x in ('-I',path)]
 obj=temp/'notify-host-metadata.o';test=temp/'notify-host-test'
 run([*flags,'-Dpwn_uart_notify_state_port=pwn_reserved_uart_notify_state_port','-c',metadata,'-o',obj])
 run([*flags,folder/'notify_binding.c',folder/'notify_binding_test.c',obj,'-o',test]);result=run([test]);assert result.startswith('Notify provider PASS:')
 return {'result':result,'sanitizers':['address','undefined'],'metadata_address_port_replaced_only_in_host_fixture':True}
