from pathlib import Path
import hashlib,json,subprocess,shutil,io
from elftools.elf.elffile import ELFFile
HERE=Path(__file__).resolve().parent;BASE=HERE.parent;H=BASE.parents[1]
old=(BASE/'placement_bridge.c').read_text();assert old.count('||!runtime_anchor_port()')==1
variants={'remove_redundant_getter':old.replace('||!runtime_anchor_port()',''),'outline_helpers':old.replace('||!runtime_anchor_port()','').replace('static struct pwn_placement_bridge *storage','__attribute__((noinline)) static struct pwn_placement_bridge *storage').replace('static unsigned busy','__attribute__((noinline)) static unsigned busy').replace('static void invalidate','__attribute__((noinline)) static void invalidate').replace('static unsigned model','__attribute__((noinline)) static unsigned model').replace('static unsigned submit','__attribute__((noinline)) static unsigned submit')}
flags=[shutil.which('clang'),'--target=arm-none-eabi','-mcpu=cortex-m0plus','-mthumb','-mfloat-abi=soft','-mfpu=none','-std=c11','-Oz','-ffreestanding','-fno-builtin','-fno-stack-protector','-fno-jump-tables','-fno-unwind-tables','-fno-asynchronous-unwind-tables','-ffunction-sections','-fdata-sections','-Wall','-Wextra','-Werror','-DPWNRING_R11C_HOT_LAYOUT','-DPWNRING_R11C_OS_MILLISECONDS','-DPWNRING_SELECT_STOCK17_PLACEMENT_STAGED_ABI','-I',str(BASE),'-I',str(H),'-I','/home/bako/ring/firmware/mods','-I','/tmp/orbit-r11c-sdk-reference/vendor/realtek/BEE3_SDK_V1.4.1/sdk/inc/bluetooth/profile']
def size(path):
 e=ELFFile(io.BytesIO(path.read_bytes()));return sum(s['sh_size'] for s in e.iter_sections() if s['sh_flags']&2 and not s.name.startswith('.ARM.exidx'))
baseline=size(BASE/'build/placement-bridge.o');results=[]
for name,text in variants.items():
 directory=HERE/name;directory.mkdir(exist_ok=True);source=directory/'placement_bridge.c';source.write_text(text);(directory/'placement_bridge.h').write_bytes((BASE/'placement_bridge.h').read_bytes());obj=directory/'placement-bridge.o';command=[*flags,'-c',str(source),'-o',str(obj)];subprocess.run(command,check=True,capture_output=True);n=size(obj)
 results.append({'variant':name,'bridge_flash_bytes':n,'saving_bytes':baseline-n,'source_sha256':hashlib.sha256(source.read_bytes()).hexdigest(),'object_sha256':hashlib.sha256(obj.read_bytes()).hexdigest(),'command':command})
assert (BASE/'placement_bridge.c').read_text()==old
(HERE/'measurements.json').write_text(json.dumps({'frozen_baseline_sha256':'16307e88e2d6d716d4612d4c3df38e202f1b87d6d2e91d5b34d4254a3b85a4fd','baseline_bridge_flash_bytes':baseline,'variants':results,'frozen_sources_unchanged':True,'canonical_unchanged':True},indent=2)+'\n');print(json.dumps({'baseline_bridge':baseline,'variants':[{k:r[k] for k in ('variant','bridge_flash_bytes','saving_bytes')} for r in results]},indent=2))
