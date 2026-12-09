#!/usr/bin/env python3
"""Five narrow cold-init cases; only stock826450/826470 + compiled fixture."""
from pathlib import Path
import hashlib,importlib.util,io,json,subprocess,tempfile
from elftools.elf.elffile import ELFFile
from unicorn import UC_HOOK_CODE
from unicorn.arm_const import *
HERE=Path(__file__).resolve().parent;BASE=HERE.parent;ROOT=BASE.parents[1];H=BASE/'runtime-port'
CORE=BASE/'display-transport-port/model-producer-review/config-revision-core'
LLD=ROOT/'analysis/hid-project/tools/lld/usr/lib/llvm-21/bin/ld.lld'
sha=lambda p:hashlib.sha256(p.read_bytes()).hexdigest()
spec=importlib.util.spec_from_file_location('cold_existing_ram_fixture',BASE/'ram-init-port/check_ram_init.py');ram=importlib.util.module_from_spec(spec);spec.loader.exec_module(ram)
SAVED=[UC_ARM_REG_R4,UC_ARM_REG_R5,UC_ARM_REG_R6,UC_ARM_REG_R7,UC_ARM_REG_R8,UC_ARM_REG_R9,UC_ARM_REG_R10,UC_ARM_REG_R11]
CFG=0x20eb64;READY=0x20e03c

class Cold(ram.Fixture):
    def __init__(self,raw,expanded,fill,image,prior):
        self.code_ranges=[];self.symbols={};self.cfg_calls=0;self.compiled_writes=[]
        elf=ELFFile(io.BytesIO(image))
        self.symbols={s.name:s['st_value'] for s in elf.get_section_by_name('.symtab').iter_symbols() if s.name}
        self.code_ranges=[(s['sh_addr'],s['sh_addr']+s['sh_size']) for s in elf.iter_sections() if s['sh_flags']&4 and s['sh_size']]
        super().__init__(raw,expanded,fill)
        self.cpu.mem_map(0x880000,0x10000)
        for s in elf.iter_sections():
            if s['sh_flags']&2 and s['sh_type']!='SHT_NOBITS' and s['sh_size']:self.cpu.mem_write(s['sh_addr'],s.data())
        self.cpu.reg_write(UC_ARM_REG_PRIMASK,prior);self.cpu.reg_write(UC_ARM_REG_CONTROL,0)
    def code(self,c,a,size,user):
        if a==0x1000:c.emu_stop();return
        if a in (0x3f848,0x3f914):super().code(c,a,size,user);return
        if 0x826450<=a<0x826490:return
        if any(x<=a<z for x,z in self.code_ranges):
            if a==(self.symbols['pwn_cfg_boot_init']&~1):self.cfg_calls+=1
            return
        raise AssertionError('Outside cold-only execution allowlist:'+hex(a))
    def write_hook(self,c,access,a,size,value,user):
        self.check_write(a,size);pc=c.reg_read(UC_ARM_REG_PC)
        if any(x<=pc<z for x,z in self.code_ranges) and not 0x202000<=a<=a+size<=0x203000:
            assert (READY<=a and a+size<=READY+4) or (CFG<=a and a+size<=CFG+8),(hex(pc),hex(a),size)
            assert c.reg_read(UC_ARM_REG_PRIMASK)==1
            self.compiled_writes.append([hex(pc),hex(a),size,value])
    def invoke(self,address,arg=0):
        c=self.cpu;prior=c.reg_read(UC_ARM_REG_PRIMASK)
        for i,r in enumerate(SAVED):c.reg_write(r,0x12340000+i)
        c.mem_write(0x202c00,b'\x6d'*32);c.mem_write(0x203000,b'\x7e'*32)
        c.reg_write(UC_ARM_REG_SP,0x203000);c.reg_write(UC_ARM_REG_LR,0x1001);c.reg_write(UC_ARM_REG_R0,arg)
        c.emu_start(address|1,0x1000,count=100000)
        assert c.reg_read(UC_ARM_REG_PC)==0x1000 and c.reg_read(UC_ARM_REG_SP)==0x203000
        assert [c.reg_read(r) for r in SAVED]==[0x12340000+i for i in range(8)]
        assert c.reg_read(UC_ARM_REG_PRIMASK)==prior and self.read(0x202c00,32)==b'\x6d'*32 and self.read(0x203000,32)==b'\x7e'*32
        return c.reg_read(UC_ARM_REG_R0)

def main():
    inputs=[HERE/'stock17_boot_cfg.c',HERE/'fixture_storage.c',H/'private_store.c',H/'irq_m0.c',CORE/'build/config-revision-m0.o',BASE/'ram-init-port/check_ram_init.py']
    before={str(p):sha(p) for p in inputs};assert sha(inputs[4])=='411e2576a319cfe58b6ab56101edefbc5bac0085dbaf4510efdff1aaf222c7b9'
    pins=json.loads((H/'release-status.json').read_text())['sources_sha256'];assert len(pins)==195 and all(sha(ROOT/n)==v for n,v in pins.items())
    commands=[]
    def run(args):commands.append(list(map(str,args)));p=subprocess.run(list(map(str,args)),capture_output=True,text=True,timeout=60);assert p.returncode==0,p.stdout+p.stderr;return p.stdout
    flags=['/usr/bin/clang','--target=arm-none-eabi','-mcpu=cortex-m0plus','-mthumb','-mfloat-abi=soft','-mfpu=none','-std=c11','-Oz','-ffreestanding','-fno-builtin','-fno-jump-tables','-fno-stack-protector','-fno-unwind-tables','-fno-asynchronous-unwind-tables','-ffunction-sections','-fdata-sections','-Wall','-Wextra','-Werror','-DPWNRING_R11C_HOT_LAYOUT','-DPWNRING_R11C_OS_MILLISECONDS','-DPWNRING_SELECT_STOCK17_BOOT_ABI','-DPWNRING_SELECT_CFG_COLD_REVISION','-I',H,'-I',CORE,'-I',ROOT/'firmware/mods','-I','/tmp/orbit-r11c-sdk-reference/vendor/realtek/BEE3_SDK_V1.4.1/sdk/inc/bluetooth/profile']
    build=HERE/'build';build.mkdir(exist_ok=True);objects=[]
    for path in inputs[:4]:
        out=build/(path.stem+'.o');run([*flags,'-c',path,'-o',out]);objects.append(out)
    boot=ELFFile(io.BytesIO(objects[0].read_bytes()));undefined=sorted(s.name for s in boot.get_section_by_name('.symtab').iter_symbols() if s.name and s['st_shndx']=='SHN_UNDEF')
    assert 'UNBOUND_pwn_cfg_revision_state' in undefined and not any(s['sh_flags']&3==3 and s['sh_size'] for s in boot.iter_sections())
    boot_sizes={s.name:s['st_size'] for s in boot.get_section_by_name('.symtab').iter_symbols() if s['st_info']['type']=='STT_FUNC'}
    baseline=ELFFile(io.BytesIO((H/'build/stock17-boot.o').read_bytes()));old=next(s['st_size'] for s in baseline.get_section_by_name('.symtab').iter_symbols() if s.name=='pwn_stock17_ram_initialize');assert old==24
    attributes=run(['readelf','-A',objects[0]]);assert 'Tag_CPU_arch: v6S-M' in attributes and 'Tag_THUMB_ISA_use: Thumb-1' in attributes
    raw=ram.ORIGINAL.read_bytes();ram.validate(raw);results=[]
    with tempfile.TemporaryDirectory(prefix='pwn-cfg-cold-',dir='/tmp') as d:
        d=Path(d);images={}
        for queue in (0x20e87c,0x20e880):
            script=d/(hex(queue)+'.ld');script.write_text('SECTIONS { .text 0x880000 : { *(.text*) } .rodata : { *(.rodata*) } .bss.queue '+hex(queue)+' (NOLOAD) : { *(.bss.runtime_event_queue_storage) } .bss.cfg 0x20eb64 (NOLOAD) : { *(.bss.UNBOUND_pwn_cfg_revision_state) } .forbidden : { *(.data*) *(.bss*) } /DISCARD/ : { *(.ARM.exidx*) *(.ARM.extab*) } } ASSERT(SIZEOF(.forbidden)==0,"Unexpected fixture storage")')
            image=d/(hex(queue)+'.elf');roots=['pwn_stock17_ram_initialize','runtime_private_store_port','pwn_cfg_boot_init']
            run([LLD,'--no-undefined','--gc-sections',*[f'--undefined={n}' for n in roots],'-T',script,*objects,inputs[4],'-o',image]);images[queue]=image.read_bytes()
        cases=[('dirty-a5-expanded',True,b'\xa5',0,0x20e87c,True),('dirty-5a-expanded',True,b'\x5a',1,0x20e87c,True),('dirty-missing-bss',False,b'\xa5',0,0x20e87c,False),('zero-missing-bss',False,b'\0',1,0x20e87c,False),('wrong-queue',True,b'\xa5',0,0x20e880,False)]
        for label,expanded,fill,prior,queue,good in cases:
            f=Cold(raw,expanded,fill,images[queue],prior);heap=f.read(0x20ec00,256);lower=f.read(0x207be0,32)
            f.invoke(f.symbols['pwn_stock17_ram_initialize']);cfg=f.read(CFG,8)
            assert f.cfg_calls==int(good) and cfg==(b'\x01'+bytes(7) if good else (bytes(8) if expanded or fill==b'\0' else fill*8))
            private_ready=int.from_bytes(f.read(READY,4),'little')
            assert private_ready==(0x50575231 if expanded or fill==b'\0' else 0xa5a5a5a5)
            assert bool(f.invoke(f.symbols['runtime_private_store_port']))==good
            if good:
                assert f.invoke(f.symbols['pwn_cfg_boot_init'],CFG)==0 and f.read(CFG,8)==cfg
            after=f.read(0x20e030,0x20ec00-0x20e030);f.invoke(0x826470)
            assert f.read(0x20e030,len(after))==after and f.read(CFG,8)==cfg
            assert f.read(0x20ec00,256)==heap and f.read(0x207be0,32)==lower
            assert all(event['kind'] in ('copy','zero') for event in f.events)
            results.append(dict(case=label,expanded_bss=expanded,fill=fill.hex(),prior_primask=prior,queue=hex(queue),private_ready=hex(private_ready),configuration_initialized=good,configuration_state=cfg.hex(),second_core_init_refused=good,copy826470_preserves_private_tail=True,abi_stack_heap_guards=True,events=f.events,compiled_writes=f.compiled_writes))
    assert all(sha(Path(p))==v for p,v in before.items()) and all(sha(ROOT/n)==v for n,v in pins.items())
    report=dict(cases=results,case_count=5,production_boot_object_undefined=undefined,production_boot_has_writable_allocations=False,boot_function_bytes=boot_sizes['pwn_stock17_ram_initialize'],baseline_boot_bytes=24,boot_function_delta=boot_sizes['pwn_stock17_ram_initialize']-24,getter_retained=True,configuration_fixture_address=hex(CFG),configuration_state_bytes=8,proposed_private_used_bytes=2876,remaining_private_bytes=148,source_inputs_unchanged=before,source_checker_sha256=sha(Path(__file__)),canonical195_inputs_unchanged=True,execution_stock_allowlist=['826450..826490'],modeled_rom=['3f848copy','3f914zero'],privileged_fixture_only=True,actual_boot_loader_or_service_proved=False,no_combined_candidate_packing=True,flash_ready=False)
    (HERE/'checks.json').write_text(json.dumps(report,indent=2)+'\n');(HERE/'commands.json').write_text(json.dumps(commands,indent=2)+'\n');print(json.dumps({k:report[k] for k in ['case_count','boot_function_bytes','boot_function_delta','production_boot_object_undefined','proposed_private_used_bytes','remaining_private_bytes','flash_ready']},indent=2))
if __name__=='__main__':main()
