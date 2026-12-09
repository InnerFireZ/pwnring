#!/usr/bin/env python3
"""Test and select the current-ring offline M0 component; never approve installation."""
from datetime import datetime, timezone
import hashlib, io, json, re, shutil, subprocess, tempfile
from pathlib import Path
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_MCLASS
from elftools.elf.elffile import ELFFile
from division_check import check_division
from abi_candidate_check import check_candidate
from stock17_nonradio_check import check_stock17
from plumbing_check import check_plumbing
from stock17_security_check import check_security
from stock17_transport_check import check_transport
from integrated_boot_check import check_integrated_boot
from clock_timer_check import check_clock_timer,check_selected_timer,check_selected_frequency
from stock17_link_check import check_link
from stock17_gatt_check import check_gatt,check_gatt_registration
from stock17_crc_check import check_crc
from app_io_check import check_app_io
from stock17_name_check import check_name
from stock17_services_check import check_services
from stock17_uptime_check import check_uptime
HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
MODS=ROOT/'firmware/mods'
SEC=HERE.parent/'no-display-security'
SDK=Path('/tmp/orbit-r11c-sdk-reference/vendor/realtek/BEE3_SDK_V1.4.1/sdk/inc/bluetooth/profile')
LLD=ROOT/'analysis/hid-project/tools/lld/usr/lib/llvm-21/bin/ld.lld'

def run(args):
    r=subprocess.run(list(map(str,args)),capture_output=True,text=True,timeout=60)
    if r.returncode:raise RuntimeError(r.stdout+r.stderr)
    return r.stdout.strip()

def inspect(path,queue=False,candidate=False,bound=False):
    elf=ELFFile(io.BytesIO(path.read_bytes()))
    assert elf['e_type']=='ET_REL' and elf['e_machine']=='EM_ARM'
    attrs=run(['readelf','-A',path]);assert re.search(r'Tag_CPU_arch:\s+v6S-M\b',attrs) and re.search(r'Tag_THUMB_ISA_use:\s+Thumb-1\b',attrs)
    symbols=list(elf.get_section_by_name('.symtab').iter_symbols())
    missing=sorted(s.name for s in symbols if s.name and s['st_shndx']=='SHN_UNDEF')
    abi=('sec_port_apply_pairable','sec_port_authenticate','__aeabi_uidiv','__aeabi_uidivmod','__aeabi_memcpy','__aeabi_memcpy4','__aeabi_memclr4')
    assert (missing or bound) and all(s.startswith(('runtime_','sec_hal_')) or (candidate and s.startswith('candidate_')) or s in abi for s in missing),missing
    if bound:assert not missing
    if not queue and not bound:assert 'runtime_anchor_port' in missing and 'sec_port_apply_pairable' in missing
    md=Cs(CS_ARCH_ARM,CS_MODE_THUMB|CS_MODE_MCLASS)
    count=allocated=code_bytes=unwind_bytes=0
    for index,section in enumerate(elf.iter_sections()):
        bits,size=int(section['sh_flags']),int(section['sh_size'])
        if bits&2:
            allocated+=size
            if bits&1 and size:
                assert queue and section.name=='.bss.pwn_event_queue' and size==600 and section['sh_type']=='SHT_NOBITS' and section['sh_addralign']==4,'Unexpected writable section '+section.name
            if section.name.startswith('.ARM.exidx'):unwind_bytes+=size
        if not(bits&4 and size):continue
        code_bytes+=size
        mappings=sorted({(int(s['st_value'])&~1,s.name.split('.')[0]) for s in symbols if s['st_shndx']==index and re.match(r'^\$[td](?:\.|$)',s.name)})
        assert mappings and mappings[0]==(0,'$t'),(section.name,mappings)
        for i,(start,kind) in enumerate(mappings):
            end=mappings[i+1][0] if i+1<len(mappings) else size
            assert 0<=start<end<=size
            if kind!='$t':continue
            data=section.data()[start:end];instructions=list(md.disasm(data,start));assert sum(x.size for x in instructions)==len(data)
            for x in instructions:
                assert not x.mnemonic.startswith('it') and x.mnemonic not in ('cbz','cbnz')
                assert x.size==2 or x.mnemonic=='bl' or (x.mnemonic=='mrs' and re.fullmatch(r'r(?:[0-9]|1[0-2]), (?:primask|ipsr)',x.op_str)) or (x.mnemonic=='msr' and re.fullmatch(r'primask, r(?:[0-9]|1[0-2])',x.op_str)),(x.mnemonic,x.op_str)
            count+=len(instructions)
    return {'allocated_bytes':allocated,'code_bytes':code_bytes,'unwind_bytes':unwind_bytes,'instructions_checked':count,
            'cpu_attributes':attrs,'unbound_symbols':missing,'writable_allocated_sections':queue}

def cantunwind_only(paths):
    for path in paths:
        elf=ELFFile(io.BytesIO(path.read_bytes()))
        for section in elf.iter_sections():
            if section.name.startswith('.ARM.exidx'):
                data=section.data();assert len(data)%8==0
                assert all(int.from_bytes(data[i+4:i+8],'little')==1 for i in range(0,len(data),8))
            assert not section.name.startswith('.ARM.extab'), section.name

def main():
    compiler=shutil.which('clang');assert compiler and LLD.is_file()
    local=[HERE/n for n in ['hid_runtime.c','keyboard_adapter.c','device.c']]
    security=[SEC/n for n in ['pairing_activation.c','security_policy.c','security_ports.c','keyboard_attributes.c']]
    shared=[MODS/n for n in ['hid_core.c','hid_upload.c']]
    staging=HERE.parent/'platform-port/hal-check/buffer_stage.c'
    evidence=[HERE.parent/'platform-port/hal-check'/n for n in ['hal-map.json','native-producer-checks.json','native-security-output-checks.json','buffer_stage.h']]
    inputs=sorted(set([HERE/'PREPARATION-GATES.md',HERE/'rejected-budget-probes.json',HERE/'stock17_brightness.c',HERE/'clock_timer_check.py',HERE/'CLOCK-TIMER.md',HERE/'integrated_boot_check.py',HERE.parent/'ram-init-port/check_ram_init.py',HERE/'stock17_transport.c',HERE/'stock17_transport_check.py',HERE/'TRANSPORT-BINDINGS.md',HERE.parent/'display-transport-port/check_native_transport.py',HERE.parent/'display-transport-port/native-transport-checks.json',HERE/'stock17_security.c',HERE/'stock17_security_check.py',HERE/'SECURITY-BINDINGS.md',HERE/'irq_m0.c',HERE/'private_store.c',HERE/'private_store_test.c',HERE/'plumbing_check.py',HERE/'PLUMBING.md',HERE/'stock17_nonradio.c',HERE/'stock17_nonradio_check.py',HERE/'STOCK17-BINDINGS.md',HERE/'RE-STATE.md',HERE.parent/'platform-port/check_stock_ports.py',HERE.parent/'platform-port/port-map.json',HERE.parent/'prepare.py',HERE/'abi_candidate.c',HERE/'abi_candidate_test.c',HERE/'abi_candidate_check.py',HERE/'BINDINGS.md',staging,*evidence]+local+security+shared+[HERE/'runtime_test.c',HERE/'event_queue.c',HERE/'event_queue_test.c',HERE/'runtime_bridge.c',HERE/'division.c',HERE/'division_check.py',HERE/'component.ld',HERE/'PLACEMENT.md',HERE/'QUEUE.md',HERE/'prepare.py',HERE/'README.md',HERE/'layout.c',MODS/'hid_libc.c',MODS/'hid_clock.h']+list(HERE.glob('*.h'))+list(SEC.glob('*.h'))+[MODS/'hid_core.h',MODS/'hid_upload.h']))
    inputs+= [HERE/'stock17_link.c',HERE/'stock17_link_check.py',HERE/'APP-LINK.md',HERE/'stock17_division.c',HERE/'STOCK-REUSE.md',HERE/'stock17_gatt.c',HERE/'stock17_gatt_register.c',HERE/'stock17_gatt_check.py',HERE/'GATT-SEND.md',HERE.parent/'display-transport-port/check_gatt_send.py',HERE.parent/'display-transport-port/check_gatt_register.py',HERE.parent/'display-transport-port/check_native_submit.py',HERE/'stock17_boot.c',HERE/'BOOT-BINDINGS.md',HERE/'stock17_crc.h',HERE/'stock17_crc_check.py',HERE/'stock17_timer.c',HERE/'stock17_clock.c',HERE/'stock17_app_io.c',HERE/'app_io_check.py',HERE/'APP-WAKE.md']
    inputs += [HERE/'stock17_name.c',HERE/'stock17_name_check.py',HERE/'NAME-BINDINGS.md',HERE/'HOT-LAYOUT.md',HERE/'hot-layout/measure.py',HERE/'hot-layout/measurement.json']
    inputs += [HERE/'memclear_test.c',HERE/'SHARED-CLEAR.md',HERE/'shared-clear/measurement.json']
    inputs += [HERE/'stock17_services.c',HERE/'stock17_services_check.py',HERE/'SERVICES-INSTALL.md',HERE/'services-integration/measurement.json']
    clock_probe=HERE.parent/'clock-api-probe'
    inputs += [HERE/'stock17_uptime_check.py',HERE/'clock_units_test.c',HERE/'clock_otp_layout.c',HERE/'UPTIME-BINDINGS.md',HERE/'clock-integration/millisecond-measurement.json',clock_probe/'independent-review/check_clock_abi.py']
    for folder in [clock_probe/'third-pass',clock_probe/'fourth-pass',clock_probe/'fifth-pass']:
        inputs += [folder/'capture-checks.json',folder/'live-trace.jsonl']+list(folder.glob('*.sample'))
    hashes={str(p.relative_to(ROOT)):hashlib.sha256(p.read_bytes()).hexdigest() for p in inputs}
    producer_evidence=json.loads(evidence[1].read_text());output_evidence=json.loads(evidence[2].read_text())
    assert producer_evidence['passed'] and len(producer_evidence['checks'])==21
    assert output_evidence['passed'] and len(output_evidence['checks'])==14
    assert not producer_evidence['producer_epoch_ordering_verified']
    for report in [producer_evidence,output_evidence]:
        assert not report['hardware_bindings_enabled'] and not report['flash_ready']
    for name,expected in producer_evidence['source_sha256'].items():
        assert hashlib.sha256((HERE.parent/'stock-code-probe'/name).read_bytes()).hexdigest()==expected,name
    with tempfile.TemporaryDirectory(prefix='r11c-runtime-check-',dir='/tmp') as temp:
        output=Path(temp)/'runtime-test'
        run([compiler,'-std=c11','-Wall','-Wextra','-Werror','-g','-O1','-fsanitize=address,undefined',
             '-fno-omit-frame-pointer','-DORBIT_LIBC_TEST','-I',MODS,'-I',SDK,HERE/'runtime_test.c',*local,*shared,*security,MODS/'hid_libc.c','-o',output])
        test=run([output]);print(test,flush=True)
        queue_output=Path(temp)/'queue-test'
        run([compiler,'-std=c11','-Wall','-Wextra','-Werror','-g','-O1','-fsanitize=address,undefined',
             '-fno-omit-frame-pointer',HERE/'event_queue.c',HERE/'event_queue_test.c','-o',queue_output])
        queue_test=run([queue_output]);print(queue_test,flush=True)
        integrated_output=Path(temp)/'integrated-test'
        run([compiler,'-std=c11','-Wall','-Wextra','-Werror','-g','-O1','-fsanitize=address,undefined',
             '-fno-omit-frame-pointer','-DORBIT_LIBC_TEST','-DRUNTIME_WITH_QUEUE','-I',MODS,'-I',SDK,HERE/'runtime_test.c',
             *local,*shared,*security,HERE/'event_queue.c',HERE/'runtime_bridge.c',MODS/'hid_libc.c','-o',integrated_output])
        integrated_test=run([integrated_output]);print('REAL QUEUE '+integrated_test,flush=True)
        candidate_output=Path(temp)/'abi-candidate-test'
        run([compiler,'-std=c11','-Wall','-Wextra','-Werror','-g','-O1','-fsanitize=address,undefined',
             '-fno-omit-frame-pointer',HERE/'abi_candidate_test.c',HERE/'abi_candidate.c',staging,'-o',candidate_output])
        candidate_host=run([candidate_output]);print(candidate_host,flush=True)
        private_output=Path(temp)/'private-store-test'
        run([compiler,'-std=c11','-Wall','-Wextra','-Werror','-g','-O1','-fsanitize=address,undefined',
             '-fno-omit-frame-pointer','-I',MODS,'-I',SDK,HERE/'private_store_test.c',HERE/'private_store.c','-o',private_output])
        private_test=run([private_output]);print(private_test,flush=True)
        private_runtime_output=Path(temp)/'private-runtime-test'
        run([compiler,'-std=c11','-Wall','-Wextra','-Werror','-g','-O1','-fsanitize=address,undefined',
             '-fno-omit-frame-pointer','-DORBIT_LIBC_TEST','-DRUNTIME_WITH_QUEUE','-DRUNTIME_WITH_PRIVATE','-I',MODS,'-I',SDK,
             HERE/'runtime_test.c',*local,*shared,*security,HERE/'event_queue.c',HERE/'runtime_bridge.c',HERE/'private_store.c',MODS/'hid_libc.c','-o',private_runtime_output])
        private_runtime_test=run([private_runtime_output]);print('REAL PRIVATE '+private_runtime_test,flush=True)
        hot_layout_host=[]
        for variant in ['direct','queue','private']:
            target=Path(temp)/('hot-layout-'+variant)
            extra=[] if variant=='direct' else ['-DRUNTIME_WITH_QUEUE']
            sources=[] if variant=='direct' else [HERE/'event_queue.c',HERE/'runtime_bridge.c']
            if variant=='private':extra+=['-DRUNTIME_WITH_PRIVATE'];sources+=[HERE/'private_store.c']
            run([compiler,'-std=c11','-Wall','-Wextra','-Werror','-g','-O1','-fsanitize=address,undefined',
                 '-fno-omit-frame-pointer','-DORBIT_LIBC_TEST','-DPWNRING_R11C_HOT_LAYOUT','-DPWNRING_R11C_OS_MILLISECONDS','-DRUNTIME_TEST_FREQUENCY=1000',*extra,'-I',MODS,'-I',SDK,
                 HERE/'runtime_test.c',*local,*shared,*security,*sources,MODS/'hid_libc.c','-o',target])
            result=run([target]);hot_layout_host.append({'variant':variant,'result':result});print('HOT '+variant+' '+result,flush=True)
        clear_output=Path(temp)/'shared-clear-test'
        run([compiler,'-std=c11','-Wall','-Wextra','-Werror','-g','-O1','-fsanitize=address,undefined',
             '-DORBIT_LIBC_TEST',MODS/'hid_libc.c',HERE/'memclear_test.c','-o',clear_output])
        clear_test=run([clear_output]);print(clear_test,flush=True)
        clock_units_output=Path(temp)/'clock-units-test'
        run([compiler,'-std=c11','-Wall','-Wextra','-Werror','-g','-O1','-fsanitize=address,undefined','-I',MODS,HERE/'clock_units_test.c','-o',clock_units_output])
        clock_units_test=run([clock_units_output]);print(clock_units_test,flush=True)
    build=HERE/'build';build.mkdir(exist_ok=True)
    flags=[compiler,'--target=arm-none-eabi','-mcpu=cortex-m0plus','-mthumb','-mfloat-abi=soft','-mfpu=none',
           '-std=c11','-Oz','-ffreestanding','-fno-builtin','-fno-stack-protector','-fno-jump-tables',
           '-fno-unwind-tables','-fno-asynchronous-unwind-tables','-ffunction-sections','-fdata-sections',
           '-Wall','-Wextra','-Werror','-DPWNRING_R11C_HOT_LAYOUT','-DPWNRING_R11C_OS_MILLISECONDS','-I',MODS,'-I',SDK]
    run([*flags,'-I','/tmp/orbit-r11c-sdk-reference/vendor/realtek/BEE3_SDK_V1.4.1/sdk/inc/platform','-c',HERE/'clock_otp_layout.c','-o',build/'clock-otp-layout.o'])
    with tempfile.TemporaryDirectory(prefix='r11c-divide-abi-',dir='/tmp') as temp:
        division_test=check_division(run,compiler,flags,LLD,HERE/'division.c',Path(temp))
    objects=[]
    for source in local+shared+security+[MODS/'hid_libc.c']:
        target=build/(source.stem+'.o');extra=['-DORBIT_LIBC_TEST'] if source.name=='hid_libc.c' else []
        run([*flags,*extra,'-c',source,'-o',target]);objects.append(target)
    partial=build/'r11c-runtime-core-m0.o';run([LLD,'-r',*objects,'-o',partial]);audit=inspect(partial)
    queue_object=build/'event-queue-m0.o';run([*flags,'-c',HERE/'event_queue.c','-o',queue_object]);queue_audit=inspect(queue_object,queue=True)
    combined_objects=list(objects)+[queue_object]
    for source in [HERE/'runtime_bridge.c',HERE/'division.c']:
        target=build/(source.stem+'.o');run([*flags,'-c',source,'-o',target]);combined_objects.append(target)
    roots=['qring_hid_register','pwn_uart_write','pwn_ota_write','qring_command_produce','qring_gap_produce',
           'qring_button_produce','qring_signal_produce','qring_keyboard_produce','qring_runtime_queue_boot_init',
           'qring_runtime_lifecycle_produce','qring_runtime_dispatch_queued']
    raw_combined=build/'r11c-runtime-queued-raw-m0.o'
    run([LLD,'-r',*combined_objects,'-o',raw_combined]);raw_combined_audit=inspect(raw_combined,queue=True)
    # Clang emits cantunwind entries even for these C no-unwind flags. Prove the
    # entries have no personalities/landing pads before their explicit discard.
    cantunwind_only([raw_combined])
    gc_combined=build/'r11c-runtime-queued-gc-unwind-m0.o'
    run([LLD,'-r','--gc-sections',*[f'--undefined={root}' for root in roots],*combined_objects,'-o',gc_combined])
    gc_combined_audit=inspect(gc_combined,queue=True)
    combined=build/'r11c-runtime-queued-m0.o'
    run([LLD,'-r','--gc-sections',*[f'--undefined={root}' for root in roots],'-T',HERE/'component.ld',*combined_objects,'-o',combined])
    combined_audit=inspect(combined,queue=True)
    assert combined_audit['unwind_bytes']==0
    assert not any(s.startswith('__aeabi_') for s in combined_audit['unbound_symbols'])
    combined_elf=ELFFile(io.BytesIO(combined.read_bytes()))
    defined={s.name for s in combined_elf.get_section_by_name('.symtab').iter_symbols() if s['st_shndx']!='SHN_UNDEF'}
    assert set(roots)<=defined
    binding_document=(HERE/'BINDINGS.md').read_text()
    documented=set(re.findall(r'^\| `((?:runtime_|sec_hal_|sec_port_)[^`]+)` \|',binding_document,re.M))
    assert documented==set(combined_audit['unbound_symbols']) and len(documented)==33
    candidate_objects=[]
    for source in [HERE/'abi_candidate.c',staging]:
        target=build/(source.stem+'.o');run([*flags,'-c',source,'-o',target]);candidate_objects.append(target)
    cantunwind_only(candidate_objects)
    candidate_roots=['pwn_candidate_stored_level','pwn_candidate_raw_context','pwn_candidate_resolve',
                     'pwn_candidate_auth_wait','pwn_candidate_reject_pairing','pwn_candidate_le_capture']
    candidate_partial=build/'r11c-runtime-abi-candidates-m0.o'
    run([LLD,'-r','--gc-sections',*[f'--undefined={root}' for root in roots+candidate_roots],'-T',HERE/'component.ld',
         *combined_objects,*candidate_objects,'-o',candidate_partial])
    candidate_audit=inspect(candidate_partial,queue=True,candidate=True)
    assert set(combined_audit['unbound_symbols'])<=set(candidate_audit['unbound_symbols']), 'Candidate must not replace real hardware ports'
    with tempfile.TemporaryDirectory(prefix='r11c-candidate-abi-',dir='/tmp') as temp:
        candidate_arm=check_candidate(run,LLD,candidate_objects+[build/'hid_libc.o'],Path(temp))
    stock_object=build/'stock17-nonradio.o'
    run([*flags,'-DPWNRING_SELECT_STOCK17_NONRADIO_ABI','-c',HERE/'stock17_nonradio.c','-o',stock_object])
    stock_object_audit=inspect(stock_object,bound=True);cantunwind_only([stock_object])
    with tempfile.TemporaryDirectory(prefix='r11c-stock17-abi-',dir='/tmp') as temp:
        stock_checks=check_stock17(run,LLD,stock_object,Path(temp),ROOT)
    selected=build/'r11c-runtime-selected-stock17-m0.o'
    run([LLD,'-r','--gc-sections',*[f'--undefined={root}' for root in roots+candidate_roots],'-T',HERE/'component.ld',
         *combined_objects,*candidate_objects,stock_object,'-o',selected])
    selected_audit=inspect(selected,queue=True,candidate=True)
    reduced={'runtime_display','runtime_stock_single','runtime_stock_hold','runtime_stock_gap'}
    assert set(selected_audit['unbound_symbols'])==set(candidate_audit['unbound_symbols'])-reduced
    assert len(set(combined_audit['unbound_symbols'])-reduced)==29
    plumbing_objects=[]
    for source in [HERE/'irq_m0.c',HERE/'private_store.c']:
        target=build/(source.stem+'.o');run([*flags,'-c',source,'-o',target]);plumbing_objects.append(target)
    cantunwind_only(plumbing_objects)
    with tempfile.TemporaryDirectory(prefix='r11c-plumbing-abi-',dir='/tmp') as temp:
        plumbing_arm=check_plumbing(run,LLD,plumbing_objects+[queue_object,build/'hid_libc.o'],Path(temp))
    security_object=build/'stock17-security.o'
    run([*flags,'-DPWNRING_SELECT_STOCK17_SECURITY_ABI','-c',HERE/'stock17_security.c','-o',security_object])
    cantunwind_only([security_object])
    with tempfile.TemporaryDirectory(prefix='r11c-security-abi-',dir='/tmp') as temp:
        security_checks=check_security(run,LLD,[security_object,build/'buffer_stage.o',build/'hid_libc.o'],Path(temp),ROOT)
    transport_object=build/'stock17-transport.o'
    run([*flags,'-DPWNRING_SELECT_STOCK17_TRANSPORT_ABI','-c',HERE/'stock17_transport.c','-o',transport_object])
    cantunwind_only([transport_object])
    with tempfile.TemporaryDirectory(prefix='r11c-transport-abi-',dir='/tmp') as temp:
        transport_checks=check_transport(run,LLD,[transport_object],Path(temp),ROOT)
    brightness_object=build/'stock17-brightness.o'
    run([*flags,'-DPWNRING_SELECT_STOCK17_BRIGHTNESS_ABI','-c',HERE/'stock17_brightness.c','-o',brightness_object])
    cantunwind_only([brightness_object])
    with tempfile.TemporaryDirectory(prefix='r11c-clock-timer-',dir='/tmp') as temp:
        clock_timer_checks=check_clock_timer(run,LLD,[brightness_object],Path(temp),ROOT)
    link_object=build/'stock17-link.o'
    run([*flags,'-DPWNRING_SELECT_STOCK17_LINK_ABI','-c',HERE/'stock17_link.c','-o',link_object])
    cantunwind_only([link_object])
    with tempfile.TemporaryDirectory(prefix='r11c-link-abi-',dir='/tmp') as temp:
        link_checks=check_link(run,LLD,[link_object],Path(temp),ROOT)
    stock_division_object=build/'stock17-division.o'
    run([*flags,'-DPWNRING_SELECT_STOCK17_DIVISION_ABI','-c',HERE/'stock17_division.c','-o',stock_division_object])
    cantunwind_only([stock_division_object])
    with tempfile.TemporaryDirectory(prefix='r11c-native-divide-',dir='/tmp') as temp:
        stock_division_checks=check_division(run,compiler,flags,LLD,HERE/'stock17_division.c',Path(temp),stock_division_object,native_stock=ROOT/'firmware/original/R11C_1304/RT11C_1.00.17_251215.bin')
    gatt_object=build/'stock17-gatt.o'
    run([*flags,'-DPWNRING_SELECT_STOCK17_GATT_ABI','-c',HERE/'stock17_gatt.c','-o',gatt_object])
    cantunwind_only([gatt_object])
    with tempfile.TemporaryDirectory(prefix='r11c-gatt-send-',dir='/tmp') as temp:
        gatt_checks=check_gatt(run,LLD,[gatt_object],Path(temp),ROOT)
    gatt_register_object=build/'stock17-gatt-register.o'
    run([*flags,'-DPWNRING_SELECT_STOCK17_GATT_ABI','-c',HERE/'stock17_gatt_register.c','-o',gatt_register_object])
    cantunwind_only([gatt_register_object])
    with tempfile.TemporaryDirectory(prefix='r11c-gatt-registration-',dir='/tmp') as temp:
        gatt_registration_checks=check_gatt_registration(run,LLD,[gatt_register_object],Path(temp),ROOT)
    boot_object=build/'stock17-boot.o'
    run([*flags,'-DPWNRING_SELECT_STOCK17_BOOT_ABI','-c',HERE/'stock17_boot.c','-o',boot_object])
    cantunwind_only([boot_object])
    stock_core=build/'stock17-hid-core.o'
    run([*flags,'-DPWNRING_SELECT_STOCK17_CRC_ABI','-include',HERE/'stock17_crc.h','-c',MODS/'hid_core.c','-o',stock_core])
    cantunwind_only([stock_core])
    with tempfile.TemporaryDirectory(prefix='r11c-native-crc-',dir='/tmp') as temp:
        crc_checks=check_crc(run,LLD,[stock_core,stock_division_object,build/'hid_libc.o'],build/'hid_core.o',Path(temp),ROOT)
    timer_object=build/'stock17-timer.o';frequency_object=build/'stock17-clock.o'
    run([*flags,'-DPWNRING_SELECT_STOCK17_TIMER_ABI','-c',HERE/'stock17_timer.c','-o',timer_object])
    run([*flags,'-DPWNRING_SELECT_STOCK17_CLOCK_ABI','-c',HERE/'stock17_clock.c','-o',frequency_object])
    cantunwind_only([timer_object,frequency_object])
    with tempfile.TemporaryDirectory(prefix='r11c-guarded-clock-',dir='/tmp') as temp:
        timer_checks=check_selected_timer(run,LLD,[timer_object],Path(temp),ROOT)
        frequency_checks=check_uptime(run,compiler,flags,LLD,[frequency_object],Path(temp),ROOT)
    app_object=build/'stock17-app-io.o'
    run([*flags,'-DPWNRING_SELECT_STOCK17_APP_IO_ABI','-c',HERE/'stock17_app_io.c','-o',app_object])
    cantunwind_only([app_object])
    with tempfile.TemporaryDirectory(prefix='r11c-app-wake-',dir='/tmp') as temp:
        app_checks=check_app_io(run,LLD,[app_object],Path(temp),ROOT)
    name_object=build/'stock17-name.o'
    run([*flags,'-DPWNRING_SELECT_STOCK17_NAME_ABI','-c',HERE/'stock17_name.c','-o',name_object])
    cantunwind_only([name_object])
    with tempfile.TemporaryDirectory(prefix='r11c-name-',dir='/tmp') as temp:
        name_checks=check_name(run,LLD,[name_object,build/'hid_libc.o'],Path(temp),ROOT)
    services_object=build/'stock17-services.o'
    run([*flags,'-DPWNRING_SELECT_STOCK17_SERVICES_ABI','-c',HERE/'stock17_services.c','-o',services_object])
    cantunwind_only([services_object])
    with tempfile.TemporaryDirectory(prefix='r11c-services-',dir='/tmp') as temp:
        services_checks=check_services(run,LLD,[services_object],Path(temp),ROOT)
    production_roots=[root for root in roots if root!='qring_runtime_queue_boot_init']+['pwn_private_initialize','pwn_stock17_ram_initialize','pwn_stock17_app_io','pwn_stock17_name_get','pwn_stock17_adv_set','pwn_stock17_name_set','pwn_stock17_services_initialize']
    production=build/'r11c-runtime-production-dec9.o'
    run([LLD,'-r','--gc-sections',*[f'--undefined={root}' for root in production_roots],'-T',HERE/'component.ld',
         *[obj for obj in combined_objects if obj not in [build/'division.o',build/'hid_core.o']],stock_division_object,stock_core,stock_object,*plumbing_objects,security_object,build/'buffer_stage.o',transport_object,brightness_object,link_object,gatt_object,gatt_register_object,boot_object,timer_object,frequency_object,app_object,name_object,services_object,'-o',production])
    production_audit=inspect(production,queue=True)
    hot_measurement=json.loads((HERE/'hot-layout/measurement.json').read_text())
    assert hot_measurement['measurements']['target']['object_sha256']=='e72c424576a4b4de2f0199e140cfe3eb4757d2a7f2ff7d538bde2caaa7ea3293'
    assert hashlib.sha256(production.read_bytes()).hexdigest()=='dec9b89ba59d6283541c2167377a7af7b9de93c33d7cd76a40f22185672435a2'
    production_elf=ELFFile(io.BytesIO(production.read_bytes()))
    production_names={symbol.name for symbol in production_elf.get_section_by_name('.symtab').iter_symbols()}
    assert not any(name.startswith(('candidate_','pwn_candidate_')) for name in production_names)
    assert {'pwnring_stage_level','pwnring_stage_resolve'}<=production_names
    resolved_plumbing={'runtime_anchor_port','runtime_malloc','runtime_free','runtime_irq_lock','runtime_irq_unlock'}
    resolved_security={'sec_hal_gap_set','sec_hal_bond_set','sec_hal_get_level','sec_hal_link_context','sec_hal_resolved_identity','sec_hal_pair_reply','sec_port_authenticate'}
    expected_ports=set(combined_audit['unbound_symbols'])-reduced-resolved_plumbing-resolved_security-{'runtime_stock_uart','runtime_stock_ota','runtime_brightness_on','runtime_brightness_off','runtime_connection','runtime_link','runtime_disconnect','runtime_server_send','runtime_server_register','runtime_timer_start','runtime_frequency','runtime_queue_wakeup_request'}
    expected_ports-={'runtime_name_apply','runtime_name_restore','runtime_ticks'}
    assert set(production_audit['unbound_symbols'])==expected_ports and len(expected_ports)==2
    # Re-link the FINAL selected ET_REL only, never recompile individual inputs.
    # Unused hardware symbols get sentinel addresses; any execution there fails.
    definitions=[f'--defsym={name}=0x90001' for name in production_audit['unbound_symbols']]
    with tempfile.TemporaryDirectory(prefix='r11c-final-object-',dir='/tmp') as temp:
        temp=Path(temp)
        final_stock=check_stock17(run,LLD,production,temp,ROOT,definitions)
        final_clock_timer=check_clock_timer(run,LLD,[production],temp,ROOT,definitions)
        final_link=check_link(run,LLD,[production],temp,ROOT,definitions)
        final_gatt=check_gatt(run,LLD,[production],temp,ROOT,definitions)
        final_gatt_registration=check_gatt_registration(run,LLD,[production],temp,ROOT,definitions)
        final_crc=check_crc(run,LLD,[production],build/'hid_core.o',temp,ROOT,definitions)
        final_timer=check_selected_timer(run,LLD,[production],temp,ROOT,definitions)
        final_frequency=check_uptime(run,compiler,flags,LLD,[production],temp,ROOT,definitions,final=True)
        final_app=check_app_io(run,LLD,[production],temp,ROOT,definitions,final=True)
        final_name=check_name(run,LLD,[production],temp,ROOT,definitions,final=True)
        final_services=check_services(run,LLD,[production],temp,ROOT,definitions,final=True)
        final_transport=check_transport(run,LLD,[production],temp,ROOT,definitions)
        final_security=check_security(run,LLD,[production],temp,ROOT,definitions)
        plumbing_definitions=[item for item in definitions if not item.startswith(('--defsym=runtime_private_store_port=','--defsym=runtime_queue_wakeup_request='))]
        final_plumbing=check_plumbing(run,LLD,[production],temp,plumbing_definitions)
        final_boot=check_integrated_boot(run,LLD,production,temp,ROOT,production_audit['unbound_symbols'])
        final_division=check_division(run,compiler,flags,LLD,HERE/'stock17_division.c',temp,production,definitions,native_stock=ROOT/'firmware/original/R11C_1304/RT11C_1.00.17_251215.bin')
    queue_elf=ELFFile(io.BytesIO(queue_object.read_bytes()))
    storage=queue_elf.get_section_by_name('.symtab').get_symbol_by_name('runtime_event_queue_storage')[0]
    assert int(storage['st_size'])==600
    layout=build/'layout-m0.o';run([*flags,'-c',HERE/'layout.c','-o',layout])
    elf=ELFFile(io.BytesIO(layout.read_bytes()));sizes={}
    for symbol in elf.get_section_by_name('.symtab').iter_symbols():
        if symbol.name.startswith('runtime_'):
            data=elf.get_section(symbol['st_shndx']).data();start=int(symbol['st_value']);sizes[symbol.name]=int.from_bytes(data[start:start+4],'little')
    assert sizes=={'runtime_state_bytes':2108,'runtime_anchor_bytes':8,'runtime_event_bytes':36,'runtime_state_alignment':4},sizes
    for name,expected in hashes.items():assert hashlib.sha256((ROOT/name).read_bytes()).hexdigest()==expected,name
    assert not list(HERE.rglob('*.bin')) and not list(HERE.rglob('*.elf'))
    report={'checked_at_utc':datetime.now(timezone.utc).isoformat(),'integrated_host_test':test,'sanitizers':['address','undefined'],
            'arm_partial_link':audit,'arm_layout':sizes,'object_path':str(partial.relative_to(ROOT)),
            'production_preparation':{'final_object_regressions':{'source_object_sha256':hashlib.sha256(production.read_bytes()).hexdigest(),
                'integrated_boot':final_boot,'clock_timer':final_clock_timer,'link':final_link,'gatt_send':final_gatt,'gatt_registration':final_gatt_registration,'crc':final_crc,'timer':final_timer,'frequency':final_frequency,'app_io':final_app,'name':final_name,'services_installation':final_services,'stock':final_stock,'transport':final_transport,'security':final_security,'plumbing':final_plumbing,'division':final_division,
                'hardware_sentinels_never_executed':True},'security_abi_checks':security_checks,'security_source_ports':sorted(resolved_security),
                'clock_timer_checks':clock_timer_checks,'brightness_source_ports':['runtime_brightness_on','runtime_brightness_off'],
                'link_checks':link_checks,'link_source_ports':['runtime_connection','runtime_link','runtime_disconnect'],
                'native_division_reuse_checks':stock_division_checks,
                'native_crc_reuse_checks':crc_checks,
                'guarded_timer_checks':timer_checks,'frequency_source_checks':frequency_checks,'clock_source_ports':['runtime_timer_start','runtime_frequency','runtime_ticks'],
                'millisecond_clock':{'selected':True,'unit_hz':1000,'native_resolution_ms':10,'sanitized_clock_units':clock_units_test,'direct_ms_saving_vs_generic_bytes':74,'pre_scheduler_clock_calls_refused':True},
                'app_io_checks':app_checks,'app_io_source_ports':['runtime_queue_wakeup_request'],
                'name_checks':name_checks,'name_source_ports':['runtime_name_apply','runtime_name_restore'],
                'service_installation_checks':services_checks,'required_service_installation_hook':services_checks['required_hook'],
                'gatt_send_checks':gatt_checks,'gatt_registration_checks':gatt_registration_checks,'gatt_source_ports':['runtime_server_send','runtime_server_register'],
                'transport_abi_checks':transport_checks,'transport_source_ports':['runtime_stock_uart','runtime_stock_ota'],
                'guarded_staging_reused_once':True,'private_store_host_test':private_test,'private_runtime_host_test':private_runtime_test,
                'target_hot_layout':{'selected':True,'default_layout_preserved':True,'flash_saved_bytes':384,'sanitized_host_variants':hot_layout_host,'measurement_sha256':hashlib.sha256((HERE/'hot-layout/measurement.json').read_bytes()).hexdigest()},
                'shared_byte_clear':{'selected':True,'generic_alignment_alias_of_byte_body':True,'flash_saved_bytes':28,'sanitized_bounds_alignment_test':clear_test,'measurement_sha256':hashlib.sha256((HERE/'shared-clear/measurement.json').read_bytes()).hexdigest()},
                'plumbing_arm_test':plumbing_arm,'arm_partial':production_audit,'remaining_ports':len(expected_ports),
                'excluded_review_layer_flash_bytes':798,'review_candidate_symbols_present':False,
                'flash_component_bytes':production_audit['allocated_bytes']-600,
                'remaining_before_other_bindings_bytes':11828-(production_audit['allocated_bytes']-600),
                'private_prefix_and_state_bytes':2124,'queue_bytes':600,'uart_reserved_bytes':8,'name_private_bytes':74,'private_total_bytes':2806,
                'reserved_anchor_to_end_bytes':3024,'remaining_private_bytes':218,
                'object_path':str(production.relative_to(ROOT)),
                'object_sha256':hashlib.sha256(production.read_bytes()).hexdigest(),
                'ram_placement_and_boot_provider_bound':True,'required_queue_address':'0x20e87c','required_stock_bss_length_patch':{'address':'0x826730','value':'0x64ac'},
                'required_boot_hook':{'call_site':'0x826708','original_target':'0x826450','replacement':'pwn_stock17_ram_initialize'},
                'required_app_hook':{'call_site':'0x826878','original_target':'0x82cfd6','replacement':'pwn_stock17_app_io'},'required_name_hooks':name_checks['required_hooks'],'all_indirect_stock_ownership_or_hardware_proven':False,'hardware_activated':False,'flash_ready':False},
            'selected_stock17_nonradio':{'checks':stock_checks,'object_audit':stock_object_audit,
                'selected_partial':selected_audit,'source_abi_bindings':sorted(reduced),'remaining_real_port_count':29,
                'unaligned_gap_input_regression_verified':True,'hardware_port_activation_verified':False,
                'added_flash_bytes':selected_audit['allocated_bytes']-candidate_audit['allocated_bytes'],
                'total_flash_component_bytes':selected_audit['allocated_bytes']-600,
                'remaining_before_other_bindings_bytes':11828-(selected_audit['allocated_bytes']-600),
                'object_path':str(selected.relative_to(ROOT)),
                'object_sha256':hashlib.sha256(selected.read_bytes()).hexdigest(),
                'selected_by_default':False,'hardware_activated':False,'full_fit_verified':False},
            'abi_candidates':{'host_test':candidate_host,'arm_argument_fixture':candidate_arm,
                'arm_partial':candidate_audit,'additional_flash_bytes':candidate_audit['allocated_bytes']-combined_audit['allocated_bytes'],
                'remaining_before_other_hardware_bindings_bytes':11828-(candidate_audit['allocated_bytes']-600),
                'object_path':str(candidate_partial.relative_to(ROOT)),
                'object_sha256':hashlib.sha256(candidate_partial.read_bytes()).hexdigest(),
                'real_hardware_port_replacements':0,'remaining_real_port_count':len(documented),
                'native_evidence_cases_reviewed':{'producer_context':21,'security_outputs':14},
                'candidate_cantunwind_only_verified':True,'source_order_verified':False,'hardware_bound':False},
            'core_queue_integration':{'host_test':integrated_test,'division_abi_test':division_test,
                'arm_component':combined_audit,'raw_before_gc':raw_combined_audit,
                'after_gc_before_cantunwind_discard':gc_combined_audit,
                'cantunwind_only_verified':True,'freestanding_no_unwind_contract_required':True,
                'flash_component_bytes':combined_audit['allocated_bytes']-600,
                'available_appended_flash_bytes':11828,
                'remaining_before_hardware_bindings_bytes':11828-(combined_audit['allocated_bytes']-600),
                'object_path':str(combined.relative_to(ROOT)),
                'object_sha256':hashlib.sha256(combined.read_bytes()).hexdigest(),
                'link_roots':roots,'hardware_binding_complete':False},
            'event_queue':{'host_test':queue_test,'arm_component':queue_audit,'storage_bytes':600,'capacity':16,
                           'state_plus_queue_bytes':sizes['runtime_state_bytes']+600,
                           'private_capacity_after_proposed_state_base':3008,'remaining_other_private_bytes':300,
                           'object_path':str(queue_object.relative_to(ROOT)),
                           'object_sha256':hashlib.sha256(queue_object.read_bytes()).hexdigest(),
                           'wakeup_task_binding_verified':False,'lifecycle_producer_binding_verified':False},
            'object_sha256':hashlib.sha256(partial.read_bytes()).hexdigest(),'sources_sha256':hashes,
            'queue_storage_included_in_state':False,'queue_storage_accounted_separately':True,
            'hardware_ports_bound':False,'event_producer_hardware_verified':False,
            'recovery_model_tested':True,'independent_physical_recovery_verified':False,
            'firmware_image_created':False,'hardware_tested':False,'flash_ready':False}
    from preferred_offline import adopt
    report=adopt(report)
    assert not list(HERE.rglob('*.bin')) and not list(HERE.rglob('*.elf'))
    (HERE/'release-status.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps({'arm_layout':sizes,'arm_partial_link':audit,'event_queue':report['event_queue'],
                      'core_queue_integration':report['core_queue_integration'],
                      'abi_candidates':report['abi_candidates'],
                      'selected_stock17_nonradio':report['selected_stock17_nonradio'],
                      'production_preparation':report['production_preparation'],
                      'object_sha256':report['object_sha256'],'flash_ready':False},indent=2))

if __name__=='__main__':main()
