#!/usr/bin/env python3
"""Source/core tests and ARM compile checks; SDK boundary modeled, no native execution."""
from pathlib import Path
import hashlib,io,json,re,shutil,subprocess,tempfile
from elftools.elf.elffile import ELFFile

HERE=Path(__file__).resolve().parent
RUNTIME=HERE.parent
ROOT=HERE.parents[3]
SEC=RUNTIME.parent/'no-display-security'
SOURCE=HERE/'stock17_pairable.c'
SELECT='PWNRING_SELECT_STOCK17_PAIRABLE_SUBMISSION_ABI'
PIN='2d0f480efde36a17bdd1896020fff2a4f2b3105da72077b1d0b9664a29aaf1c2'
SDK_CALL='((unsigned (*)(void))(uintptr_t)0x83be69u)()'


def run(args):
    result=subprocess.run(list(map(str,args)),capture_output=True,text=True,timeout=60)
    if result.returncode:raise RuntimeError(result.stdout+result.stderr)
    return result.stdout.strip()


def check_host(run_command,compiler,directory):
    """Reusable by prepare.py: actual port/core sources, only SDK call modeled."""
    directory=Path(directory);original=SOURCE.read_text()
    include='#include "../../no-display-security/security_ports.h"'
    assert original.count(SDK_CALL)==original.count(include)==1
    fixture=directory/'pairable-submission-host.c';output=directory/'pairable-submission-host'
    fixture.write_text('unsigned test_sdk_pairable_submit(void);\n'+original.replace(include,'#include "security_ports.h"').replace(SDK_CALL,'test_sdk_pairable_submit()'))
    run_command([compiler,'-std=c11','-Wall','-Wextra','-Werror','-O1','-g','-fsanitize=address,undefined',
                 '-fno-omit-frame-pointer','-ffunction-sections','-fdata-sections','-Wl,--gc-sections',
                 '-D'+SELECT,'-I',SEC,fixture,HERE/'submission_test.c',SEC/'security_ports.c',SEC/'pairing_activation.c','-o',output])
    result=run_command([output]);assert 'PASS:25 checks' in result
    assert SOURCE.read_text()==original
    return {'host_source_core_checks':25,'sanitizers':['address','undefined'],'result':result,
            'sdk_submission_boundary_modeled':True,'native_body_executed':False,'fake_applied_event_generated':False}


def main():
    raw=(ROOT/'firmware/original/R11C_1304/RT11C_1.00.17_251215.bin').read_bytes()
    assert hashlib.sha256(raw).hexdigest()==PIN
    bindings=(RUNTIME/'BINDINGS.md').read_text()
    assert '| `sec_port_apply_pairable` |83be69/816350 translates submission result;' in bindings
    compiler=shutil.which('clang');assert compiler
    with tempfile.TemporaryDirectory(prefix='r11c-pairable-source-',dir='/tmp') as directory:
        d=Path(directory);host=check_host(run,compiler,d);obj=d/'stock17-pairable.o'
        flags=[compiler,'--target=arm-none-eabi','-mcpu=cortex-m0plus','-mthumb','-mfloat-abi=soft',
               '-std=c11','-Oz','-ffreestanding','-fno-builtin','-fno-stack-protector','-fno-unwind-tables',
               '-fno-asynchronous-unwind-tables','-ffunction-sections','-fdata-sections','-Wall','-Wextra','-Werror']
        rejected=subprocess.run([*flags,'-c',str(SOURCE),'-o',str(obj)],capture_output=True,text=True,timeout=30)
        assert rejected.returncode and 'Select only with the pinned stock17 SDK submission ABI' in rejected.stderr
        run([*flags,'-D'+SELECT,'-c',SOURCE,'-o',obj])
        data=obj.read_bytes();elf=ELFFile(io.BytesIO(data));symbols=list(elf.get_section_by_name('.symtab').iter_symbols())
        assert elf.elfclass==32 and elf.little_endian and elf['e_type']=='ET_REL' and elf['e_machine']=='EM_ARM'
        assert not [s.name for s in symbols if s.name and s['st_shndx']=='SHN_UNDEF']
        function=[s for s in symbols if s.name=='sec_port_apply_pairable'];assert len(function)==1 and function[0]['st_value']&1
        assert not any(s['sh_flags']&3==3 and s['sh_size'] for s in elf.iter_sections())
        attrs=run(['readelf','-A',obj]);assert re.search(r'Tag_CPU_arch:\s+v6S-M\b',attrs) and re.search(r'Tag_THUMB_ISA_use:\s+Thumb-1\b',attrs)
        code=sum(s['sh_size'] for s in elf.iter_sections() if s['sh_flags']&4)
        unwind=sum(s['sh_size'] for s in elf.iter_sections() if s.name.startswith('.ARM.exidx'))
    sources=[SOURCE,HERE/'submission_test.c',Path(__file__),SEC/'security_ports.c',SEC/'security_ports.h',SEC/'pairing_activation.c',SEC/'pairing_activation.h',RUNTIME/'BINDINGS.md']
    report={'stock17_sha256':PIN,'compile_selection_guard':SELECT,'unguarded_compile_rejected':True,
            'recorded_sdk_entry':'0x83be69','recorded_submission_route':'runtime-port/BINDINGS.md:117',
            'host_checks':host,'arm_compile':{'elf32_le_arm_et_rel':True,'cpu':'v6S-M/Thumb-1','code_bytes':code,'cantunwind_bytes':unwind,'writable_allocated_bytes':0,'undefined_symbols':[]},
            'accepted_submission_result':'PAIR_PENDING','failed_submission_or_zero_token_result':'PAIR_FAILED',
            'completion_event_implemented':False,'production_adopted':False,'native_or_device_execution':False,
            'source_sha256':{str(p.relative_to(ROOT)):hashlib.sha256(p.read_bytes()).hexdigest() for p in sources},
            'temporary_artifacts_removed':True,'flash_ready':False}
    (HERE/'submission-checks.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(report,indent=2))

if __name__=='__main__':main()
