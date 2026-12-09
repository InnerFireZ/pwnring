#!/usr/bin/env python3
"""One isolated target RAM-layout measurement; no production selection or image."""
import hashlib,importlib.util,io,json,shutil,subprocess
from pathlib import Path
from elftools.elf.elffile import ELFFile
HERE=Path(__file__).resolve().parent;PORT=HERE.parent;ROOT=PORT.parents[2];BUILD=PORT/'build';MODS=ROOT/'firmware/mods'
PIN='0aef8ec11f82aa4ddb1d3b0ff60811c94c7424906ce157094934795ad8674f81'
SDK=Path('/tmp/orbit-r11c-sdk-reference/vendor/realtek/BEE3_SDK_V1.4.1/sdk/inc/bluetooth/profile')
LLD=ROOT/'analysis/hid-project/tools/lld/usr/lib/llvm-21/bin/ld.lld'
MEMBERS=['hid_runtime.o','keyboard_adapter.o','device.o','hid_upload.o','pairing_activation.o','security_policy.o','security_ports.o','keyboard_attributes.o','hid_libc.o','event-queue-m0.o','runtime_bridge.o','stock17-division.o','stock17-hid-core.o','stock17-nonradio.o','irq_m0.o','private_store.o','stock17-security.o','buffer_stage.o','stock17-transport.o','stock17-brightness.o','stock17-link.o','stock17-gatt.o','stock17-gatt-register.o','stock17-boot.o','stock17-timer.o','stock17-clock.o','stock17-app-io.o','stock17-name.o']
ROOTS=['qring_hid_register','pwn_uart_write','pwn_ota_write','qring_command_produce','qring_gap_produce','qring_button_produce','qring_signal_produce','qring_keyboard_produce','qring_runtime_lifecycle_produce','qring_runtime_dispatch_queued','pwn_private_initialize','pwn_stock17_ram_initialize','pwn_stock17_app_io','pwn_stock17_name_get','pwn_stock17_adv_set','pwn_stock17_name_set']
SOURCES={n:(PORT/n.replace('.o','.c'),[]) for n in ['hid_runtime.o','keyboard_adapter.o','device.o','runtime_bridge.o','private_store.o']}
SOURCES.update({'hid_upload.o':(MODS/'hid_upload.c',[]),'stock17-hid-core.o':(MODS/'hid_core.c',['-DPWNRING_SELECT_STOCK17_CRC_ABI','-include',PORT/'stock17_crc.h']),'stock17-boot.o':(PORT/'stock17_boot.c',['-DPWNRING_SELECT_STOCK17_BOOT_ABI']),'stock17-name.o':(PORT/'stock17_name.c',['-DPWNRING_SELECT_STOCK17_NAME_ABI'])})
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def main():
 frozen=HERE/'inputs'
 if not frozen.exists():
  assert sha(BUILD/'r11c-runtime-production-prep-m0.o')==PIN
  frozen.mkdir()
  for name in MEMBERS+['r11c-runtime-production-prep-m0.o']:shutil.copyfile(BUILD/name,frozen/name)
 assert sha(frozen/'r11c-runtime-production-prep-m0.o')==PIN
 commands=[]
 def run(args):
  args=list(map(str,args));commands.append(args);r=subprocess.run(args,capture_output=True,text=True,timeout=60);assert not r.returncode,r.stdout+r.stderr;return r.stdout
 flags=[shutil.which('clang'),'--target=arm-none-eabi','-mcpu=cortex-m0plus','-mthumb','-mfloat-abi=soft','-mfpu=none','-std=c11','-Oz','-ffreestanding','-fno-builtin','-fno-stack-protector','-fno-jump-tables','-fno-unwind-tables','-fno-asynchronous-unwind-tables','-ffunction-sections','-fdata-sections','-Wall','-Wextra','-Werror','-I',MODS,'-I',SDK]
 spec=importlib.util.spec_from_file_location('runtime_measure_prepare',PORT/'prepare.py');prepare=importlib.util.module_from_spec(spec)
 import sys;sys.path.insert(0,str(PORT));spec.loader.exec_module(prepare)
 receipts={};inputs={str(p.relative_to(ROOT)):sha(p) for p in [frozen/n for n in MEMBERS]}
 for selected in [False,True]:
  folder=HERE/('target' if selected else 'baseline');folder.mkdir(exist_ok=True);objects=[]
  for name in MEMBERS:
   if selected and name in SOURCES:
    source,extra=SOURCES[name];obj=folder/name
    run([*flags,'-DPWNRING_R11C_HOT_LAYOUT',*extra,'-c',source,'-o',obj]);objects.append(obj)
   else:objects.append(frozen/name)
  output=folder/'component.o';run([LLD,'-r','--gc-sections',*[f'--undefined={r}' for r in ROOTS],'-T',PORT/'component.ld',*objects,'-o',output])
  audit=prepare.inspect(output,queue=True)
  if not selected:assert sha(output)==PIN,'Reproduce production before comparing'
  assert audit['unbound_symbols']==['runtime_notify','runtime_ticks','sec_port_apply_pairable']
  receipts['target' if selected else 'baseline']={'object_sha256':sha(output),'raw_flash_bytes':audit['allocated_bytes']-600,'code_bytes':audit['code_bytes'],'audit':audit,'object_path':str(output.relative_to(ROOT))}
 assert all(sha(ROOT/n)==h for n,h in inputs.items())
 source_paths=[MODS/'hid_core.h',PORT/'hid_runtime.h',PORT/'keyboard_adapter.h',*{source for source,extra in SOURCES.values()}]
 result={'production_baseline_sha256':PIN,'input_objects_sha256':inputs,'sources_sha256':{str(p.relative_to(ROOT)):sha(p) for p in source_paths},'measurements':receipts,'flash_saved_bytes':receipts['baseline']['raw_flash_bytes']-receipts['target']['raw_flash_bytes'],'production_selection_changed':False,'regressions_run':False,'flash_ready':False}
 (HERE/'measurement.json').write_text(json.dumps(result,indent=2)+'\n');(HERE/'commands.json').write_text(json.dumps(commands,indent=2)+'\n');print(json.dumps(result['measurements']));print('SAVED',result['flash_saved_bytes'])
if __name__=='__main__':main()
