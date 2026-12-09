#!/usr/bin/env python3
"""Separate offline integration candidate; never selects production or emits firmware."""
import hashlib,importlib.util,io,json,sys,tempfile
from pathlib import Path
from elftools.elf.elffile import ELFFile
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
def module(name,path):
 spec=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m
def main(extra_sources=(),extra_roots=(),extra_checks=None,output_name='input-provider-integration',baseline_receipt=None):
 p=module('runtime_preparation',HERE/'prepare.py')
 from stock17_button_check import check_button
 from pairable_final_check import check_pairable
 notify=module('final_notify_checks',HERE/'notify-binding/check_notify_binding.py')
 pairable=module('final_pairable_checks',HERE/'pairable-binding/check_submission.py')
 flags=notify.flags()+['-I',HERE];out=HERE/output_name;out.mkdir(exist_ok=True)
 baseline=HERE/'build/r11c-runtime-production-dec9.o'
 assert hashlib.sha256(baseline.read_bytes()).hexdigest()=='dec9b89ba59d6283541c2167377a7af7b9de93c33d7cd76a40f22185672435a2'
 sources=[(HERE/'stock17_button.c','PWNRING_SELECT_STOCK17_BUTTON_ABI'),
          (HERE/'notify-binding/notify_binding.c','PWNRING_SELECT_STOCK17_GATT_ABI'),
          (HERE/'notify-binding/stock17_notify_backend.c','PWNRING_SELECT_STOCK17_GATT_ABI'),
          (HERE.parent/'display-transport-port/uart_notify_state.c','PWNRING_SELECT_STOCK17_GATT_ABI'),
          (HERE/'pairable-binding/stock17_pairable.c','PWNRING_SELECT_STOCK17_PAIRABLE_SUBMISSION_ABI')]+list(extra_sources)
 roots=['qring_hid_register','pwn_uart_write','pwn_ota_write','qring_command_produce','qring_gap_produce',
        'qring_button_produce','qring_signal_produce','qring_keyboard_produce','qring_runtime_lifecycle_produce','qring_runtime_dispatch_queued',
        'pwn_private_initialize','pwn_stock17_ram_initialize','pwn_stock17_app_io','pwn_stock17_name_get','pwn_stock17_adv_set','pwn_stock17_name_set','pwn_stock17_services_initialize',
        'pwn_stock17_button_gpio','pwn_stock17_button_timer','pwn_stock17_button_release','pwn_stock17_button_short','pwn_stock17_button_hold','runtime_notify','pwn_uart_notify_observe']+list(extra_roots)
 stages=['pwnring_stage_level','pwnring_stage_resolve'];commands=[]
 def run(args):commands.append(list(map(str,args)));return p.run(args)
 with tempfile.TemporaryDirectory(prefix='pwn-input-providers-',dir='/tmp') as temporary:
  temp=Path(temporary);objects=[baseline];sizes={}
  for source,guard in sources:
   selections=[guard] if isinstance(guard,str) else guard
   target=temp/(source.stem+'.o');run([*flags,*['-D'+g for g in selections],'-c',source,'-o',target]);p.cantunwind_only([target]);objects.append(target)
   e=ELFFile(io.BytesIO(target.read_bytes()));sizes[str(source.relative_to(p.ROOT))]=sum(s['sh_size'] for s in e.iter_sections() if s['sh_flags']&2 and not s.name.startswith('.ARM.exidx'))
  candidate=out/'r11c-input-providers-candidate-m0.o'
  run([p.LLD,'-r','--gc-sections',*[f'--undefined={n}' for n in roots+stages],'-T',HERE/'component.ld',*objects,'-o',candidate])
  audit=p.inspect(candidate,queue=True,bound=True);e=ELFFile(io.BytesIO(candidate.read_bytes()));symbols={s.name for s in e.get_section_by_name('.symtab').iter_symbols() if s['st_shndx']!='SHN_UNDEF'}
  assert set(roots+stages)<=symbols
  tests={}
  tests['physical_button']=check_button(run,flags,p.LLD,[candidate],temp,p.ROOT)
  tests['notify']=notify.check_notify(run,p.LLD,[candidate],temp,p.ROOT)
  tests['pairable_host']=pairable.check_host(run,flags[0],temp)
  tests['pairable_final']=check_pairable(run,p.LLD,[candidate],temp)
  if extra_checks:tests.update(extra_checks(run,p.LLD,candidate,temp,p.ROOT))
  checks=[('stock',lambda:p.check_stock17(run,p.LLD,candidate,temp,p.ROOT,[])),
   ('clock_timer',lambda:p.check_clock_timer(run,p.LLD,[candidate],temp,p.ROOT,[])),
   ('link',lambda:p.check_link(run,p.LLD,[candidate],temp,p.ROOT,[])),
   ('gatt_send',lambda:p.check_gatt(run,p.LLD,[candidate],temp,p.ROOT,[])),
   ('gatt_registration',lambda:p.check_gatt_registration(run,p.LLD,[candidate],temp,p.ROOT,[])),
   ('crc',lambda:p.check_crc(run,p.LLD,[candidate],HERE/'build/hid_core.o',temp,p.ROOT,[])),
   ('timer',lambda:p.check_selected_timer(run,p.LLD,[candidate],temp,p.ROOT,[])),
   ('frequency',lambda:p.check_uptime(run,flags[0],flags,p.LLD,[candidate],temp,p.ROOT,[],final=True)),
   ('app_io',lambda:p.check_app_io(run,p.LLD,[candidate],temp,p.ROOT,[],final=True)),
   ('name',lambda:p.check_name(run,p.LLD,[candidate],temp,p.ROOT,[],final=True)),
   ('services_installation',lambda:p.check_services(run,p.LLD,[candidate],temp,p.ROOT,[],final=True)),
   ('transport',lambda:p.check_transport(run,p.LLD,[candidate],temp,p.ROOT,[])),
   ('security_abi',lambda:p.check_security(run,p.LLD,[candidate],temp,p.ROOT,[])),
   ('plumbing',lambda:p.check_plumbing(run,p.LLD,[candidate],temp,[])),
   ('integrated_boot',lambda:p.check_integrated_boot(run,p.LLD,candidate,temp,p.ROOT,[])),
   ('division',lambda:p.check_division(run,flags[0],flags,p.LLD,HERE/'stock17_division.c',temp,candidate,[],native_stock=p.ROOT/'firmware/original/R11C_1304/RT11C_1.00.17_251215.bin'))]
  for name,check in checks:tests[name]=check();print('PASS',name,flush=True)
  report={'baseline_object_sha256':hashlib.sha256(baseline.read_bytes()).hexdigest(),'candidate_object_sha256':hashlib.sha256(candidate.read_bytes()).hexdigest(),
   'candidate_object_path':str(candidate.relative_to(p.ROOT)),'source_sizes':sizes,'roots':roots,'staging_exports':stages,'audit':audit,'final_object_checks':tests,
   'flash_component_bytes':audit['allocated_bytes']-600,'new_flash_component_bytes':audit['allocated_bytes']-600-12119,
   'private_storage':{'button_address':'20eb28','button_bytes':16,'total_bytes':2824,'cold_zeroed_span_bytes':3024,'free_bytes':200,'additional_writable_elf_sections':False},
   'sources_sha256':{str(s.relative_to(p.ROOT)):hashlib.sha256(s.read_bytes()).hexdigest() for s,_ in sources},
   'baseline_source_receipt_sha256':hashlib.sha256(Path(baseline_receipt or HERE/'release-status.json').read_bytes()).hexdigest(),
   'selected_production_changed':False,'notification_publisher_installed':False,'pairable_completion_installed':False,'hardware_tested':False,'flash_ready':False}
  (out/'qualification.json').write_text(json.dumps(report,indent=2)+'\n');(out/'commands.json').write_text(json.dumps(commands,indent=2)+'\n')
  print(json.dumps({k:report[k] for k in ['candidate_object_sha256','flash_component_bytes','new_flash_component_bytes','selected_production_changed','flash_ready']}))
  return report
if __name__=='__main__':main()
