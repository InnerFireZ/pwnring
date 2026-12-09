#!/usr/bin/env python3
"""Real isolated source compile/strict link; never package, approve or flash."""
import argparse, hashlib, json, re, shutil, subprocess, sys
from pathlib import Path
from audit_m0 import inspect
from generate_startup import generate
import header_check
from elftools.elf.elffile import ELFFile
HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[1]
RT=ROOT/'analysis/r11c-1304-stock/runtime-port'
SEC=RT.parent/'no-display-security'
MODS=ROOT/'firmware/mods'
SDK=Path('/tmp/orbit-r11c-sdk-reference/vendor/realtek/BEE3_SDK_V1.4.1/sdk')
LLD=ROOT/'analysis/hid-project/tools/lld/usr/lib/llvm-21/bin/ld.lld'
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def check_executable(path):
    audit=inspect(path);assert audit['type']=='ET_EXEC' and not audit['unbound_symbols']
    with path.open('rb') as stream:
        elf=ELFFile(stream)
        for s in elf.iter_sections():
            if not s['sh_flags']&2 or not s['sh_size']:continue
            start=int(s['sh_addr']);end=start+int(s['sh_size'])
            if 0x826000<=start<end<=0x84a000:
                assert not s['sh_flags']&1,('writable application flash',s.name)
                if start<0x826400:assert s.name=='.app_header' and end<=0x826400
            elif 0x207c00<=start<end<=0x209c00:pass
            else:assert s.name=='RAM_VECTOR_TABLE' and start==0x200000 and end==0x2000e8,(s.name,start,end)
        for segment in elf.iter_segments():
            if segment['p_type']=='PT_LOAD' and segment['p_filesz']:
                start=int(segment['p_paddr']);end=start+int(segment['p_filesz'])
                assert 0x826000<=start<end<=0x84a000,('load bytes outside application',start,end)
    return audit
def check_config():
    c=(HERE/'config/mem_config.h').read_text()+(HERE/'config/flash_map.h').read_text()
    ld=(HERE/'config/mem_define.ld').read_text()
    expected={'APP_GLOBAL_SIZE':0x2000,'HEAP_DATA_ON_SIZE':0xc400,'SHARE_CACHE_RAM_SIZE':0}
    for name,value in {**expected,'APP_GLOBAL_ADDR':0x207c00,'BANK0_APP_ADDR':0x826000,'BANK0_APP_SIZE':0x24000}.items():
        match=re.search(r'^#define\s+'+name+r'\s+(0x[0-9a-fA-F]+|[0-9]+)u?\s*$',c,re.M)
        assert match and int(match[1],0)==value,(name,'C config mismatch')
    for name,value in {**expected,'APP_ADDR':0x826000,'APP_SIZE':0x24000}.items():
        match=re.search(r'^'+name+r'\s*=\s*(0x[0-9a-fA-F]+|[0-9]+);',ld,re.M)
        assert match and int(match[1],0)==value,(name,'generated linker config mismatch')
    script=(HERE/'current-owned.ld').read_text()
    for name,origin,length in [('HEADER',0x826000,0x400),('APP',0x826400,0x23c00),('GLOBALS',0x207c00,0x2000),('HEAP',0x209c00,0xc400)]:
        match=re.search(name+r'\s*\([rwx]+\)\s*:\s*ORIGIN\s*=\s*(0x[0-9a-fA-F]+),\s*LENGTH\s*=\s*(0x[0-9a-fA-F]+)',script)
        assert match and (int(match[1],0),int(match[2],0))==(origin,length),(name,'target linker mismatch')
def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--sdk',type=Path,default=SDK)
    p.add_argument('--build-dir',type=Path,default=HERE/'build')
    p.add_argument('--sysroot',type=Path,help='Actual ARM C-library sysroot; never host headers')
    p.add_argument('--source',type=Path,action='append',default=[])
    p.add_argument('--bench-uart-input',action='store_true',help='THIS opened bench ring only; exclude from normal/new-ring builds')
    p.add_argument('--failure-site-diagnostic',action='store_true',help='THIS opened bench ring only; deferred failure/pairable diagnostics')
    p.add_argument('--update-admission-diagnostic',action='store_true',help='THIS opened bench ring only; deferred OTA/layout bench observations')
    p.add_argument('--link',action='store_true',help='Strict link with real SDK libraries/imports')
    a=p.parse_args()
    if a.failure_site_diagnostic and not a.bench_uart_input:p.error('--failure-site-diagnostic requires --bench-uart-input')
    if a.update_admission_diagnostic and not a.bench_uart_input:p.error('--update-admission-diagnostic requires --bench-uart-input')
    sdk=a.sdk.resolve();out=a.build_dir.resolve();out.mkdir(parents=True,exist_ok=True)
    if a.link and (out/'current-owned.elf').exists():(out/'current-owned.elf').unlink()
    cc=shutil.which('clang');assert cc and LLD.is_file();check_config()
    commands=[]
    def run(args):
        args=list(map(str,args));commands.append(args)
        r=subprocess.run(args,cwd=HERE,text=True,capture_output=True,timeout=60)
        return dict(command=args,returncode=r.returncode,stdout=r.stdout,stderr=r.stderr)
    startup,system,src_start,original_system,adaptation=generate(sdk,out)
    includes=[HERE,HERE/'config',RT,SEC,MODS]+[sdk/s for s in [
      'bin/upperstack_img/upperstack_0_0','inc/app','inc/bluetooth/gap',
      'inc/bluetooth/gap/gap_lib','inc/bluetooth/profile','inc/bluetooth/profile/server',
      'inc/bluetooth/profile/client','inc/os','inc/peripheral','inc/platform',
      'inc/platform/cmsis','src/ble/privacy']]
    flags=[cc,'--target=arm-none-eabi','-mcpu=cortex-m0plus','-mthumb','-mfloat-abi=soft',
      '-mfpu=none','-std=c11','-Oz','-ffreestanding','-fno-short-enums','-fno-builtin','-fno-stack-protector',
      '-fno-jump-tables','-fno-unwind-tables','-fno-asynchronous-unwind-tables',
      '-ffunction-sections','-fdata-sections','-Wall','-Wextra',
      '-DPWNRING_R11C_HOT_LAYOUT','-DPWNRING_R11C_OS_MILLISECONDS',
      '-DSUPPORT_ALONE_UPPERSTACK_IMG','-include',sdk/'inc/platform/app_define.h',
      '-include',HERE/'config/owned_startup.h']
    if a.bench_uart_input:flags += ['-DPWNRING_BENCH_UART_INPUT=1']
    if a.failure_site_diagnostic:flags += ['-DPWNRING_FAILURE_SITE_DIAGNOSTIC=1']
    if a.update_admission_diagnostic:flags += ['-DPWNRING_UPDATE_ADMISSION_DIAGNOSTIC=1']
    stdlibs=[]
    if a.sysroot:
        sysroot=a.sysroot.resolve();flags+=['--sysroot='+str(sysroot)]
        # Debian's genuine cross-newlib package has this explicit directory;
        # do not fall back to the host's C-library headers.
        header=sysroot/'usr/include/newlib'
        if header.is_dir():flags+=['-isystem',header]
        multilib=sysroot/'usr/lib/arm-none-eabi/newlib/thumb/v6-m/nofp'
        if (multilib/'libc_nano.a').is_file():
            stdlibs=[multilib/'libc_nano.a']
            if (multilib/'libm.a').is_file():stdlibs.append(multilib/'libm.a')
        runtimes=sorted(sysroot.glob('usr/lib/gcc/arm-none-eabi/*/thumb/v6-m/nofp/libgcc.a'))
        assert len(runtimes)<=1,'ambiguous ARM compiler runtime version'
        stdlibs+=runtimes
    for inc in includes:flags+=['-I',inc]
    sources=sorted(HERE.glob('*.c'))
    assert HERE/'owned_device.c' in sources, 'source-owned device provider missing'
    sources += [RT/n for n in ['private_store.c','event_queue.c','runtime_bridge.c',
                               'irq_m0.c','hid_runtime.c','keyboard_adapter.c','division.c']]
    sources += [MODS/n for n in ['hid_core.c','hid_upload.c','hid_libc.c']]
    sources += [SEC/n for n in ['pairing_activation.c','security_policy.c','security_ports.c','keyboard_attributes.c']]
    sources += [sdk/'src/mcu/peripheral'/n for n in ['rtl876x_uart.c','rtl876x_gpio.c',
                  'rtl876x_rcc.c','rtl876x_pinmux.c','rtl876x_nvic.c','rtl876x_i2c.c']]
    sources += [sdk/'src/platform/dfu_flash.c']
    adc_bridge=HERE/'owned_adc_bridge.c'
    if adc_bridge.is_file():sources += [sdk/'src/mcu/peripheral/rtl876x_adc.c']
    sources += [s.resolve() for s in a.source]+[system,startup]
    assert len(sources)==len(set(sources)),'duplicate source'
    results=[];objects=[]
    for i,s in enumerate(sources):
        obj=out/(f'{i:02d}-'+s.stem+'.o');extra=[]
        if s.name=='hid_libc.c':extra+=['-DORBIT_LIBC_TEST']
        # Only scalar-boundary bridges consume SDK small-enum aggregates.
        # Portable state and paired board/source drivers retain their int ABI.
        if s in (adc_bridge,HERE/'owned_server_bridge.c'):extra+=['-fshort-enums']
        before=sha(s)
        r=run([*flags,*extra,'-MD','-MF',obj.with_suffix('.d'),'-c',s,'-o',obj]);r['source']=str(s)
        r['source_sha256_at_compile']=before;r['source_stable_during_compile']=before==sha(s)
        dep=obj.with_suffix('.d');r['dependencies_sha256']={}
        if dep.is_file():
            for name in dep.read_text().replace('\\\n',' ').partition(':')[2].split():
                f=Path(name);f=f if f.is_absolute() else HERE/f
                if f.is_file():r['dependencies_sha256'][str(f.resolve())]=sha(f)
        if r['returncode']==0:objects.append(obj);r['object_sha256']=sha(obj)
        results.append(r)
    complete=all(r['returncode']==0 and r['source_stable_during_compile'] and r['source_sha256_at_compile']==sha(Path(r['source'])) for r in results)
    partial=out/'owned-compiled-subset.o'
    partial_result=run([LLD,'-r',*objects,'-o',partial]) if objects else None
    audit=None;audit_error=None
    if partial_result and partial_result['returncode']==0:
        try:audit=inspect(partial)
        except AssertionError as error:audit_error=str(error)
    libraries=[sdk/'bin/gcc'/n for n in ['rom_symbol_gcc.axf','gap_utils.a','bee3_sdk.a']]
    if adc_bridge.is_file():libraries.append(sdk/'bin/gcc/adc.a')
    layout=None;layout_error=None;reference_headers=None;header_result=None
    if complete:
        try:
            layout,layout_source,layout_object=header_check.prepare(flags,out,run)
            reference_headers=header_check.references(ROOT,layout)
        except AssertionError as error:layout_error=str(error)
    link=None;linked_audit=None;linked_guard_error=None
    if a.link and complete and audit is not None and layout is not None and layout_error is None:
        link=run([LLD,'--no-undefined','--fatal-warnings','--gc-sections','--orphan-handling=error',
          '-T',HERE/'current-owned.ld','-Map='+str(out/'current-owned.map'),*objects,
          '-T',libraries[0],'--start-group',*libraries[1:],*stdlibs,'--end-group',
          '-o',out/'current-owned.elf'])
        if link['returncode']==0:
            try:
                linked_audit=check_executable(out/'current-owned.elf')
                header_result=header_check.executable(out/'current-owned.elf',layout)
            except AssertionError as error:linked_guard_error=str(error)
    used=set(sources+[src_start,original_system,HERE/'current-owned.ld',HERE/'build.py',HERE/'audit_m0.py',HERE/'generate_startup.py',HERE/'header_check.py'])
    if layout is not None:used.update([layout_source,layout_object])
    used.update((HERE/'config').glob('*'));used.update(s for s in libraries+stdlibs if s.is_file())
    for dep in out.glob('*.d'):
        for name in dep.read_text().replace('\\\n',' ').partition(':')[2].split():
            f=Path(name);f=f if f.is_absolute() else HERE/f
            if f.is_file():used.add(f.resolve())
    final_source_stable=all(r['source_sha256_at_compile']==sha(Path(r['source'])) and
        all(Path(name).is_file() and sha(Path(name))==digest for name,digest in r['dependencies_sha256'].items()) for r in results)
    strict_success=linked_audit is not None and linked_guard_error is None and header_result is not None and final_source_stable
    report=dict(flags=list(map(str,flags)),sources=list(map(str,sources)),
      inputs_sha256={str(s):sha(s) for s in sorted(used)},compile_results=results,
      all_sources_compiled=complete,partial_link=partial_result,partial_audit=audit,
      partial_audit_error=audit_error,strict_link_requested=a.link,strict_link_result=link,
      strict_link_audit=linked_audit,strict_link_guard_error=linked_guard_error,
      post_link_sources_and_headers_stable=final_source_stable,
      strict_link_elf_sha256=sha(out/'current-owned.elf') if strict_success else None,
      sdk_compiled_header_layout=layout,header_layout_error=layout_error,
      actual_reference_headers=reference_headers,linked_header_checks=header_result,
      startup_edit='Only .cpu cortex-m4 -> .cpu cortex-m0plus',
      generated_system_init_adaptation=adaptation,
      sdk_libraries_recorded_not_abi_qualified=list(map(str,libraries)),
      actual_c_library_inputs=list(map(str,stdlibs)),
      runtime_ram_arguments=[0x2000,0xc400,0],hardware_or_boot_qualified=False,
      firmware_package_created=False,flash_ready=False)
    (out/'build-report.json').write_text(json.dumps(report,indent=2)+'\n')
    (out/'commands.json').write_text(json.dumps(commands,indent=2)+'\n')
    print(json.dumps(dict(compiled=len(objects),sources=len(sources),all_sources_compiled=complete,
      partial_m0_audit=audit is not None,report=str(out/'build-report.json'),flash_ready=False)))
    return 0 if complete and final_source_stable and audit is not None and layout_error is None and (not a.link or strict_success) else 1
if __name__=='__main__':sys.exit(main())
