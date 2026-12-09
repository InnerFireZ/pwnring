#!/usr/bin/env python3
"""One guarded menu/manual-heart candidate batch; no production selection."""
import hashlib,importlib.util,json,sys
from pathlib import Path
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from qualify_input_providers import main as qualify
from menu_final_check import check_menu_final
from integrated_boot_check import check_retired_keyboard_boot

def extra_checks(run,linker,component,temp,root):
 source=HERE/'menu-binding/check_heart_gate.py';spec=importlib.util.spec_from_file_location('final_heart_gate',source);heart=importlib.util.module_from_spec(spec);spec.loader.exec_module(heart)
 menu=check_menu_final(run,linker,component,temp,root)
 request=heart.check_request_gate(run,linker,[component],temp)
 host=heart.check_host(run,__import__('shutil').which('clang'),temp)
 boot=check_retired_keyboard_boot(run,linker,component,temp,root)
 (component.parent/'retired-keyboard-boot-checks.json').write_text(json.dumps(boot,indent=2)+'\n')
 proofs=[Path(__file__),HERE/'qualify_input_providers.py',HERE/'menu_final_check.py',HERE/'retired_keyboard_boot_check.py',source,HERE/'menu-binding/check_menu.py',HERE/'menu-binding/menu-source-checks.json',HERE/'menu-binding/heart-gate-checks.json',HERE.parent/'pulse-removal-review/heart-identity-checks.json']
 return {'menu':menu,'manual_heart_request':request,'manual_heart_host':host,'retired_keyboard_boot':boot,
         'menu_batch_sources_sha256':{str(p.relative_to(root)):hashlib.sha256(p.read_bytes()).hexdigest() for p in proofs}}

def qualify_menu(baseline_receipt=None):
 return qualify(extra_sources=[(HERE/'menu-binding/stock17_menu.c',['PWNRING_SELECT_STOCK17_MENU_ABI','PWNRING_NO_HEART_MENU']),
                        (HERE/'menu-binding/stock17_heart_gate.c',['PWNRING_SELECT_STOCK17_HEART_REQUEST_ABI','PWNRING_NO_HEART_MEASUREMENT'])],
         extra_roots=['pwn_stock17_menu_next','pwn_stock17_menu_restore','pwn_stock17_heart_request_gate'],
         extra_checks=extra_checks,output_name='menu-provider-integration',baseline_receipt=baseline_receipt)
if __name__=='__main__':qualify_menu()
