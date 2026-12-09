"""Run the proved native send path through the exact selected runtime object."""
import hashlib,io,sys
from elftools.elf.elffile import ELFFile

def check_gatt(run,linker,objects,temp,root,definitions=()):
 sys.path.insert(0,str(root/'analysis/r11c-1304-stock/display-transport-port'))
 import check_gatt_send as native
 raw=native.t.ORIGINAL.read_bytes();assert hashlib.sha256(raw).hexdigest()==native.t.PIN
 pages,evidence=native.captured_pages()
 image=temp/'selected-gatt-send-test.elf'
 run([linker,'-Ttext=0x850000','--entry=runtime_server_send',*definitions,*objects,'-o',image])
 elf=ELFFile(io.BytesIO(image.read_bytes()));symbols={s.name:int(s['st_value']) for s in elf.get_section_by_name('.symtab').iter_symbols()}
 compiled=[(int(s['sh_addr']),s.data()) for s in elf.iter_sections() if int(s['sh_flags'])&2 and s['sh_type']!='SHT_NOBITS' and int(s['sh_size'])]
 results=native.sends(raw,pages,symbols['runtime_server_send'],compiled)
 assert len(results)==11 and all(r['passed'] for r in results)
 import check_native_submit as submit
 submit_pages,submit_evidence=submit.captured_pages()
 real_submit=submit.submissions(raw,submit_pages,symbols['runtime_server_send'],compiled)
 assert len(real_submit)==4 and all(r['passed'] for r in real_submit)
 assert native.t.ORIGINAL.read_bytes()==raw
 return {'cases':results,'original_stock17_sha256':native.t.PIN,'current_unit_pages':evidence,
         'real_submit_cases':real_submit,'real_submit_pages':submit_evidence,
         'source_port':'runtime_server_send','caller_buffer_copied_before_acceptance':True,
         'native_rejection_and_credit_guards_executed':True,
         'substitutions':['connection validator result','allocator/copy/free','11 older cases model8113dc;4 real-submit cases model next104 enqueue813b50','log'],
         'remote_delivery_or_completion_proven':False,'hardware_tested':False,'flash_ready':False}

def check_gatt_registration(run,linker,objects,temp,root,definitions=()):
 sys.path.insert(0,str(root/'analysis/r11c-1304-stock/display-transport-port'))
 import check_gatt_register as native
 raw=native.t.ORIGINAL.read_bytes();assert hashlib.sha256(raw).hexdigest()==native.t.PIN
 pages,evidence=native.captured_pages()
 image=temp/'selected-gatt-register-test.elf'
 run([linker,'-Ttext=0x850000','--entry=runtime_server_register',*definitions,*objects,'-o',image])
 elf=ELFFile(io.BytesIO(image.read_bytes()));symbols={s.name:int(s['st_value']) for s in elf.get_section_by_name('.symtab').iter_symbols()}
 compiled=[(int(s['sh_addr']),s.data()) for s in elf.iter_sections() if int(s['sh_flags'])&2 and s['sh_type']!='SHT_NOBITS' and int(s['sh_size'])]
 results={'registration':native.registrations(raw,pages,symbols['runtime_server_register'],compiled),
          'capacity':native.capacities(raw,pages),'general_callback':native.general_callback(raw,pages)}
 assert sum(map(len,results.values()))==14 and all(r['passed'] for cases in results.values() for r in cases)
 assert native.t.ORIGINAL.read_bytes()==raw
 return {'cases':results,'original_stock17_sha256':native.t.PIN,'current_unit_pages':evidence,
         'source_port':'runtime_server_register','attribute_and_callback_storage_retained':True,
         'failure_may_append_record_and_must_not_retry':True,'extra_native_service_heap_bytes':28,
         'required_capacity_patch':{'address':'0x82d7f6','from':'0520','to':'0620'},
         'substitutions':['zero allocator/free','native divide result','registration request acceptance','init readiness/built-in initialization','log'],
         'registration_completion_or_live_capacity_change_proven':False,'hardware_tested':False,'flash_ready':False}
