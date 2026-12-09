#!/usr/bin/env python3
"""Isolated configuration binding: one strict failure-map, no provider substitutes."""
from pathlib import Path
import collections,hashlib,importlib.util,io,json,re,subprocess,tempfile
from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection
HERE=Path(__file__).resolve().parent; BASE=HERE.parent; ROOT=BASE.parents[1]; H=BASE/'runtime-port'
OLD=BASE/'step-removal-review/menu-variant/layout-review'
spec=importlib.util.spec_from_file_location('old_helpers',OLD/'strict_map.py'); old=importlib.util.module_from_spec(spec);spec.loader.exec_module(old)
LLD=old.LLD; PORTS=old.PORTS
sha=old.sha; elf=old.elf; allocated=old.allocated; symbols=old.symbols; undef=old.undef; functions=old.function_counter; relocs=old.allocated_relocations
CORE=BASE/'display-transport-port/model-producer-review/config-revision-core'
COLD=BASE/'config-revision-cold-review'
BULK=BASE/'display-transport-port/model-producer-review/bulk-wrapper-prototype/two-owner'
SCALAR=BASE/'scalar-entry-redirect-review/scalar12-only'
A38=OLD/'numeric-step-menu-combined.o'; COMBINED=HERE/'configuration-bound-candidate.o'
BOOT='.text.pwn_stock17_ram_initialize'
PINS={A38:'a38a9dedaa3bbe5cb97462bf00c67cb385ed35e47caf84d37abf84f4acfa9897',
CORE/'build/config-revision-m0.o':'411e2576a319cfe58b6ab56101edefbc5bac0085dbaf4510efdff1aaf222c7b9',
BULK/'build/owner-wrappers.o':'c436c79955a269b9af1aa9bd10e3109c5c335473ae51b77d1932676e9f98ce71',
SCALAR/'build/scalar12.o':'b6331a31f5c281676ef12f29ce53aa8f0419a92d7f7ef5e138c864f44b2dcb20',
COLD/'build/stock17_boot_cfg.o':'fc26f9a861667324a0e29ee4cf8efaa1d93203564931f53e9dbf9e05c160dcaa',
SCALAR/'checks.json':'3b0a2f9b6aa7aecd29105c1f016897c6016594bddb7a67a7858f63c2f965fa75',
BULK/'checks.json':'52116924db5cdb341d313e0e70c28f822e0a420e7ec20ebe80174aa27bd730ae'}
commands=[]
def run(args):
    args=list(map(str,args));commands.append(args);r=subprocess.run(args,capture_output=True,text=True,timeout=60)
    assert r.returncode==0,r.stdout+r.stderr
    return r

def prepare():
    for p,v in PINS.items():assert sha(p)==v,(str(p),sha(p))
    canonical=json.loads((H/'release-status.json').read_text())['sources_sha256'];assert len(canonical)==195
    assert all(sha(ROOT/p)==v for p,v in canonical.items())
    cold=(COLD/'stock17_boot_cfg.c').read_text()
    a=cold.index('struct pwn_private_store *runtime_private_store_port(void)\n{'); b=cold.index('\nvoid pwn_stock17_ram_initialize(void)',a)
    # Reuse the unchanged original getter instead of emitting a duplicate.
    boot=cold[:a]+'extern struct pwn_private_store *runtime_private_store_port(void);\n'+cold[b:]
    (HERE/'stock17_boot_cfg_bound.c').write_text(boot)
    (HERE/'revision_storage.c').write_text('''/* Real target-owned cold-zeroed state; no function substitute. */
#include "config_revision.h"
#if !defined(PWNRING_SELECT_CFG_COLD_REVISION)
#error Select only with reviewed expanded cold initialization
#endif
_Static_assert(sizeof(struct pwn_cfg_revision)==8,"Pinned revision storage");
struct pwn_cfg_revision UNBOUND_pwn_cfg_revision_state;
''')
    (HERE/'scalar_veneer.S').write_text('''#ifndef PWNRING_SELECT_STOCK17_SCALAR_CONFIG_ABI
#error Select only with exact scalar12 entry routing
#endif
#if !defined(__arm__) || !defined(__thumb__) || !defined(__ARM_ARCH_6M__)
#error Cortex-M0 Thumb only
#endif
.syntax unified
.cpu cortex-m0plus
.thumb
.section .text.pwn_cfg_scalar12_veneer,"ax",%progbits
.balign 4
.global pwn_cfg_scalar12_veneer
.type pwn_cfg_scalar12_veneer,%function
.thumb_func
pwn_cfg_scalar12_veneer:
 ldr r1,1f
 bx r1
1: .word pwn_cfg_scalar12_write
.size pwn_cfg_scalar12_veneer,.-pwn_cfg_scalar12_veneer
''')
    flags=json.loads((COLD/'commands.json').read_text())[0];flags=flags[:flags.index('-c')]
    for source,name in [('stock17_boot_cfg_bound.c','boot.o'),('revision_storage.c','state.o'),('scalar_veneer.S','scalar-veneer.o')]:
        use=flags if source.endswith('.c') else ['/usr/bin/clang','--target=arm-none-eabi','-mcpu=cortex-m0plus','-mthumb','-DPWNRING_SELECT_STOCK17_SCALAR_CONFIG_ABI']
        run(use+['-c',HERE/source,'-o',HERE/name])
    proto=allocated(COLD/'build/stock17_boot_cfg.o');new=allocated(HERE/'boot.o')
    assert new[BOOT]['sh_size']==48 and new[BOOT].data()==proto[BOOT].data()
    boot_relocs=[x for x in relocs(HERE/'boot.o') if x[0]==BOOT]
    proto_relocs=[x for x in relocs(COLD/'build/stock17_boot_cfg.o') if x[0]==BOOT]
    assert len(boot_relocs)==len(proto_relocs)==4
    for x,y in zip(sorted(boot_relocs),sorted(proto_relocs)):
        assert x[:4]==y[:4]
        if x[3]=='runtime_private_store_port':
            assert x[4:]==('SHN_UNDEF',0) and y[4:]==('.text.runtime_private_store_port',1)
        else: assert x==y
    assert '.text.runtime_private_store_port' not in new
    assert allocated(HERE/'scalar-veneer.o')['.text.pwn_cfg_scalar12_veneer']['sh_size']==8
    assert allocated(HERE/'scalar-veneer.o')['.text.pwn_cfg_scalar12_veneer'].data()[:4].hex()=='00490847'
    objs=[CORE/'build/config-revision-m0.o',SCALAR/'build/scalar12.o',BULK/'build/owner-wrappers.o',HERE/'scalar-veneer.o',HERE/'boot.o',HERE/'state.o']
    for p in objs:
        for s in elf(p).iter_sections():
            if s.name.startswith('.ARM.exidx'):
                assert all(int.from_bytes(s.data()[i+4:i+8],'little')==1 for i in range(0,s['sh_size'],8))
    run(['/usr/lib/llvm-21/bin/llvm-objcopy','--remove-section='+BOOT,A38,HERE/'without-old-boot.o'])
    run([LLD,'-r','-T',H/'component.ld',HERE/'without-old-boot.o',*objs,'-o',COMBINED])
    before=allocated(A38);after=allocated(COMBINED)
    for name,s in before.items():
        if name==BOOT:continue
        n=after[name];assert (s['sh_type'],s['sh_flags'],s['sh_size'],s['sh_addralign'])==(n['sh_type'],n['sh_flags'],n['sh_size'],n['sh_addralign']),name
        if s['sh_type']!='SHT_NOBITS':assert s.data()==n.data(),name
    assert relocs(HERE/'without-old-boot.o')==collections.Counter(x for x in relocs(A38) if x[0]!=BOOT)
    assert all(functions(COMBINED)[k]>=n for k,n in functions(A38).items())
    assert sum(functions(COMBINED).values())==190
    assert undef(COMBINED)==PORTS and elf(COMBINED)['e_type']=='ET_REL'
    writes={n:s['sh_size'] for n,s in after.items() if s['sh_flags']&1};assert writes=={'.bss.pwn_event_queue':600,'.bss.UNBOUND_pwn_cfg_revision_state':8},writes
    raw=sum(s['sh_size'] for s in after.values() if s['sh_type']!='SHT_NOBITS');assert raw==15307,raw
    states=[s for s in symbols(COMBINED) if s.name=='UNBOUND_pwn_cfg_revision_state'];assert len(states)==1
    state=states[0];assert state['st_info']['type']=='STT_OBJECT' and state['st_size']==8 and isinstance(state['st_shndx'],int)
    text=(OLD/'strict-failure-map.ld').read_text()
    text=text.replace('  APPEND (rx)','  CFG_OWNER (rx) : ORIGIN = 0x83eb24, LENGTH = 0xac\n  CFG_BEGIN (rx) : ORIGIN = 0x83f06c, LENGTH = 0x74\n  CFG_BOOT (rx) : ORIGIN = 0x83e91c, LENGTH = 0x30\n  APPEND (rx)')
    text=text.replace(' flash PT_LOAD FLAGS(5);',' cfg_owner PT_LOAD FLAGS(5); cfg_begin PT_LOAD FLAGS(5); cfg_boot PT_LOAD FLAGS(5); flash PT_LOAD FLAGS(5);')
    text=text.replace('  .callback_f : { *(.text.pwn_stock17_name_set) } > CALLBACK_F :callback_f','''  .cfg_scalar_veneer 0x83a84c : { *(.text.pwn_cfg_scalar12_veneer) } > CALLBACK_F :callback_f
  .cfg_bulk_veneer 0x83a854 : { *(.text.pwn_cfg_bulk_veneer) } > CALLBACK_F :callback_f
  .cfg_bulk_proxy 0x83a85c : { *(.text.pwn_cfg_bulk_original_proxy) } > CALLBACK_F :callback_f
  .cfg_commit 0x83a860 : { *(.text.pwn_cfg_write_commit) *(.text.runtime_irq_lock) *(.text.runtime_irq_unlock) } > CALLBACK_F :callback_f''')
    text=text.replace('*(.text.pwn_placement_preempt) } > STEP_X','*(.text.pwn_placement_preempt) *(.text.pwn_cfg_read_begin) } > STEP_X')
    text=text.replace('*(.text.pwn_placement_normal) } > STEP_Y','*(.text.pwn_placement_normal) *(.text.pwn_cfg_read_valid) } > STEP_Y')
    text=text.replace('  .text : { *(.text*) }','''  .cfg_owner : { *(.text.pwn_cfg_owner_wrappers) *(.text.pwn_cfg_boot_init) } > CFG_OWNER :cfg_owner
  .cfg_begin : { *(.text.pwn_cfg_write_begin) } > CFG_BEGIN :cfg_begin
  .cfg_boot : { *(.text.pwn_stock17_ram_initialize) } > CFG_BOOT :cfg_boot
  .text : { *(.text*) }''')
    text=text.replace('  .forbidden (NOLOAD)','  .bss.cfg_revision 0x20eb64 (NOLOAD) : { *(.bss.UNBOUND_pwn_cfg_revision_state) } > PRIVATE :ram\n  .forbidden (NOLOAD)')
    text+='\nASSERT(SIZEOF(.bss.cfg_revision)==8,"Wrong configuration state size")\nASSERT(UNBOUND_pwn_cfg_revision_state==0x20eb64,"Wrong configuration state address")\n'
    (HERE/'strict-configuration.ld').write_text(text)
    report=dict(base_sha256=sha(A38),combined_sha256=sha(COMBINED),raw_flash_bytes=raw,flash_delta=raw-14795,functions=190,undefined_ports=PORTS,
       state_actual_nobits_bytes=8,state_target_address='0x20eb64',private_used_bytes=2876,private_remaining_bytes=148,queue_bytes=600,
       boot_bytes=48,old_boot_bytes=24,boot_body_and_relocations_match_cold_prototype=True,unchanged_existing_getter=True,
       every_nonboot_original_allocated_section_unchanged=True,only_removed_original_section=BOOT,input_pins={str(p.relative_to(ROOT)):v for p,v in PINS.items()},
       new_sources_sha256={n:sha(HERE/n) for n in ['stock17_boot_cfg_bound.c','revision_storage.c','scalar_veneer.S']},commands=commands,
       canonical195_inputs_unchanged=True,gc_icf_lto=False,production_selected=False,flash_ready=False)
    (HERE/'combine-checks.json').write_text(json.dumps(report,indent=2)+'\n');return report

if __name__=='__main__':
    assert not (HERE/'strict-attempt.json').exists(),'Frozen attempt already exists; do not rebuild its inputs'
    r=prepare();print(json.dumps({k:r[k] for k in ['combined_sha256','raw_flash_bytes','functions','undefined_ports','private_remaining_bytes']},indent=2))
