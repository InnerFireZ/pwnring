#!/usr/bin/env python3
"""Staged real core/bridge; peripheral model/submit remain UNBOUND in candidate."""
from pathlib import Path
import hashlib,importlib.util,io,json,shutil,subprocess,sys,tempfile
from elftools.elf.elffile import ELFFile
HERE=Path(__file__).resolve().parent;H=HERE.parents[1];ROOT=H.parents[2];MODS=ROOT/'firmware/mods';SEC=H.parent/'no-display-security'
SDK=Path('/tmp/orbit-r11c-sdk-reference/vendor/realtek/BEE3_SDK_V1.4.1/sdk/inc/bluetooth/profile');LLD=ROOT/'analysis/hid-project/tools/lld/usr/lib/llvm-21/bin/ld.lld'
PIN='64e090b50153fba75b661223cd2564c185d3a25eb7fe5c37b653edeb8898c02b';UNBOUND=['runtime_placement_model','runtime_placement_submit']
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def run(args):
 p=subprocess.run(list(map(str,args)),capture_output=True,text=True,timeout=60)
 if p.returncode:raise RuntimeError(p.stdout+p.stderr)
 return p.stdout.strip()
def main():
 c=shutil.which('clang');assert c and LLD.is_file();canonical=H/'build/r11c-runtime-production-prep-m0.o';assert sha(canonical)==PIN
 original_receipt=json.loads((H/'release-status.json').read_text());assert all(sha(ROOT/n)==v for n,v in original_receipt['sources_sha256'].items())
 sources=[HERE/'staged_test.c',HERE/'hid_runtime_staged.c',HERE/'placement_bridge.c',H/'placement-binding/placement.c',H/'keyboard_adapter.c',H/'device.c',MODS/'hid_core.c',MODS/'hid_upload.c',*[SEC/n for n in ('pairing_activation.c','security_policy.c','security_ports.c','keyboard_attributes.c')],MODS/'hid_libc.c']
 includes=['-I',HERE,'-I',H,'-I',MODS,'-I',SDK];commands=[];hosts=[];build=HERE/'build';build.mkdir(exist_ok=True)
 def command(args):commands.append(list(map(str,args)));return run(args)
 with tempfile.TemporaryDirectory(prefix='pwn-staged-placement-',dir='/tmp') as d:
  t=Path(d)
  for hot in (False,True):
   for variant in ('direct','queue','private'):
    defs=['-DORBIT_LIBC_TEST','-DPWNRING_PLACEMENT_HOST_FIXTURE'];extra=[]
    if hot:defs+=['-DPWNRING_R11C_HOT_LAYOUT','-DPWNRING_R11C_OS_MILLISECONDS','-DRUNTIME_TEST_FREQUENCY=1000']
    if variant!='direct':defs+=['-DRUNTIME_WITH_QUEUE'];extra+=[H/'event_queue.c',H/'runtime_bridge.c']
    if variant=='private':defs+=['-DRUNTIME_WITH_PRIVATE'];extra+=[H/'private_store.c']
    out=t/('host-'+str(hot)+'-'+variant)
    command([c,'-std=c11','-O1','-g','-Wall','-Wextra','-Werror','-fsanitize=address,undefined','-fno-omit-frame-pointer',*defs,*includes,*sources,*extra,'-o',out]);result=command([out]);assert 'R11C runtime PASS:' in result and 'Staged placement PASS:231 checks' in result
    hosts.append({'hot_layout':hot,'variant':variant,'result':result});print('PASS host',hot,variant,flush=True)
  flags=[c,'--target=arm-none-eabi','-mcpu=cortex-m0plus','-mthumb','-mfloat-abi=soft','-mfpu=none','-std=c11','-Oz','-ffreestanding','-fno-builtin','-fno-stack-protector','-fno-jump-tables','-fno-unwind-tables','-fno-asynchronous-unwind-tables','-ffunction-sections','-fdata-sections','-Wall','-Wextra','-Werror','-DPWNRING_R11C_HOT_LAYOUT','-DPWNRING_R11C_OS_MILLISECONDS',*includes]
  core=build/'hid-runtime-staged.o';bridge=build/'placement-bridge.o';lease=H/'placement-binding/build/placement-m0.o'
  command([*flags,'-c',HERE/'hid_runtime_staged.c','-o',core]);command([*flags,'-DPWNRING_SELECT_STOCK17_PLACEMENT_STAGED_ABI','-c',HERE/'placement_bridge.c','-o',bridge])
  sys.path.insert(0,str(H));spec=importlib.util.spec_from_file_location('staged_prepare_tools',H/'prepare.py');p=importlib.util.module_from_spec(spec);spec.loader.exec_module(p);p.cantunwind_only([core,bridge])
  names=['hid_runtime.o','keyboard_adapter.o','device.o','hid_upload.o','pairing_activation.o','security_policy.o','security_ports.o','keyboard_attributes.o','hid_libc.o','event-queue-m0.o','runtime_bridge.o','stock17-division.o','stock17-hid-core.o','stock17-nonradio.o','irq_m0.o','private_store.o','stock17-security.o','buffer_stage.o','stock17-transport.o','stock17-brightness.o','stock17-link.o','stock17-gatt.o','stock17-gatt-register.o','stock17-boot.o','stock17-timer.o','stock17-clock.o','stock17-app-io.o','stock17-name.o','stock17-services.o']
  old=[H/'build'/n for n in names];roots=original_receipt['production_preparation']['link_roots'];stages=['pwnring_stage_level','pwnring_stage_resolve'];base_roots=roots[:17]
  reproduced=t/'dec9.o';command([LLD,'-r','--gc-sections',*[f'--undefined={n}' for n in base_roots],'-T',H/'component.ld',*old,'-o',reproduced]);assert sha(reproduced)=='dec9b89ba59d6283541c2167377a7af7b9de93c33d7cd76a40f22185672435a2'
  baseline=t/'staged-base.o';command([LLD,'-r','--gc-sections',*[f'--undefined={n}' for n in base_roots],'-T',H/'component.ld',core,*old[1:],bridge,lease,'-o',baseline])
  extra_specs=[(H/'stock17_button.c',['PWNRING_SELECT_STOCK17_BUTTON_ABI']),(H/'notify-binding/notify_binding.c',['PWNRING_SELECT_STOCK17_GATT_ABI']),(H/'notify-binding/stock17_notify_backend.c',['PWNRING_SELECT_STOCK17_GATT_ABI']),(H.parent/'display-transport-port/uart_notify_state.c',['PWNRING_SELECT_STOCK17_GATT_ABI']),(H/'pairable-binding/stock17_pairable.c',['PWNRING_SELECT_STOCK17_PAIRABLE_SUBMISSION_ABI']),(H/'menu-binding/stock17_menu.c',['PWNRING_SELECT_STOCK17_MENU_ABI','PWNRING_NO_HEART_MENU']),(H/'menu-binding/stock17_heart_gate.c',['PWNRING_SELECT_STOCK17_HEART_REQUEST_ABI','PWNRING_NO_HEART_MEASUREMENT'])]
  extras=[]
  for n,(source,defs) in enumerate(extra_specs):
   out=t/(str(n)+'.o');command([*flags,*['-D'+v for v in defs],'-c',source,'-o',out]);p.cantunwind_only([out]);extras.append(out)
  candidate=build/'placement-staged-candidate.o';command([LLD,'-r','--gc-sections',*[f'--undefined={n}' for n in roots+stages],'-T',H/'component.ld',baseline,*extras,'-o',candidate]);audit=p.inspect(candidate,queue=True)
  assert audit['unbound_symbols']==UNBOUND;elf=ELFFile(io.BytesIO(candidate.read_bytes()));defined={s.name for s in elf.get_section_by_name('.symtab').iter_symbols() if s['st_shndx']!='SHN_UNDEF'};assert set(roots+stages)<=defined
  from m0_staged_check import check_m0
  compiled=check_m0(command,flags,sources,t,core,bridge,H)
  inputs=[HERE/n for n in ('hid_runtime_staged.c','placement_bridge.c','placement_bridge.h','staged_test.c','check_staged.py','m0_staged_check.py','source-transform.json')]+[H/'placement-binding/placement.c',H/'placement-binding/placement.h',H/'hid_runtime.c',H/'runtime_test.c']
  report={'host_regression_and_placement_variants':hosts,'compiled_m0':compiled,'candidate_path':str(candidate.relative_to(ROOT)),'candidate_sha256':sha(candidate),'candidate_audit':audit,'flash_bytes':audit['allocated_bytes']-600,'new_flash_vs_canonical_bytes':audit['allocated_bytes']-600-13419,'roots':roots,'staging_exports':stages,'unbound_ports':UNBOUND,'storage':{'start':'20eb38','end_exclusive':'20eb64','new_tail_bytes':44,'coordinator_bytes':36,'generation_bytes':4,'restore_attempt_latch_bytes':4,'total_private_bytes':2868,'remaining_private_bytes':156,'runtime_state_bytes':2108,'prefix_bytes':2124,'queue_bytes':600,'queue_address':'20e87c','new_writable_elf_allocation_bytes':0},'source_sha256':{str(x.relative_to(ROOT)):sha(x) for x in inputs},'canonical_object_unchanged':sha(canonical)==PIN,'canonical_sources_unchanged':all(sha(ROOT/n)==v for n,v in original_receipt['sources_sha256'].items()),'model_and_submit_only_modeled_in_fixtures':True,'peripheral_contracts_qualified':False,'production_selected':False,'flash_ready':False}
  assert report['canonical_object_unchanged'] and report['canonical_sources_unchanged'];(HERE/'checks.json').write_text(json.dumps(report,indent=2)+'\n');(HERE/'commands.json').write_text(json.dumps(commands,indent=2)+'\n')
  print(json.dumps({k:report[k] for k in ('candidate_sha256','flash_bytes','new_flash_vs_canonical_bytes','unbound_ports','storage','compiled_m0','flash_ready')},indent=2))
if __name__=='__main__':main()
