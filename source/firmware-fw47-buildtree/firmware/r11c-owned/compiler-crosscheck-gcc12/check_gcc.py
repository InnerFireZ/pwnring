#!/usr/bin/env python3
"""One frozen configuration, genuine GCC/GAS, unchanged strict LLD/ISA guards."""
from pathlib import Path
import argparse, hashlib, io, json, shutil, struct, subprocess, sys
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
APP = HERE.parent
BASE = APP/'build-control-abi-review-v2'
GCC = Path('/tmp/pwnring-gcc-enum-default/usr/bin/arm-none-eabi-gcc')
ASDIR = Path('/tmp/pwnring-binutils-crosscheck-2.47/extracted/usr/arm-none-eabi/bin')
STACK_USAGE = False
sys.path.insert(0, str(APP))
import build, header_check

def sha(p): return hashlib.sha256(Path(p).read_bytes()).hexdigest()
def run(args):
    args = list(map(str, args))
    p = subprocess.run(args, cwd=APP, text=True, capture_output=True, timeout=60)
    return dict(command=args, returncode=p.returncode, stdout=p.stdout, stderr=p.stderr)
def gcc_args(args):
    assert args[0].endswith('/clang')
    return [str(GCC), '-B'+str(ASDIR)+'/', *[str(x) for x in args[1:] if str(x) not in ('--target=arm-none-eabi', '-mfpu=none')], *(['-fstack-usage'] if STACK_USAGE else [])]
def symbol_data(path, name):
    elf = ELFFile(io.BytesIO(path.read_bytes()))
    s = elf.get_section_by_name('.symtab').get_symbol_by_name(name)[0]
    section = elf.get_section(s['st_shndx'])
    offset = s['st_value'] - section['sh_addr']
    return section.data()[offset:offset+s['st_size']]
def geometry(path):
    elf = ELFFile(io.BytesIO(path.read_bytes()))
    segments = [s for s in elf.iter_segments() if s['p_type']=='PT_LOAD' and s['p_filesz']]
    return dict(flash_load_bytes=sum(s['p_filesz'] for s in segments),
                flash_load_end=max(s['p_paddr']+s['p_filesz'] for s in segments),
                sections=[dict(name=s.name,address=s['sh_addr'],bytes=s['sh_size'],flags=s['sh_flags'])
                          for s in elf.iter_sections() if s['sh_flags']&2])
def probe(out, name, source, flags, count):
    c = out/(name+'.c'); obj = out/(name+'.o'); c.write_text(source)
    result = run([*flags, '-c', c, '-o', obj])
    assert result['returncode']==0, result['stderr']
    return dict(values=struct.unpack('<'+'I'*count,symbol_data(obj,'values')),
                source_sha256=sha(c),object_sha256=sha(obj),compile=result)

def main():
    global BASE, STACK_USAGE
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--baseline-report',type=Path,default=BASE/'build-report.json')
    parser.add_argument('--expected-clang-sha256',default='12675e75f44eaa757c4655f204254d0a38ac1422276e2f77d3cf69fd63e907ec')
    parser.add_argument('--stack-usage',action='store_true')
    args=parser.parse_args(); BASE=args.baseline_report.resolve().parent; STACK_USAGE=args.stack_usage
    baseline = json.loads(args.baseline_report.read_text())
    assert baseline['strict_link_elf_sha256']==args.expected_clang_sha256
    assert GCC.is_file() and (ASDIR/'as').is_file()
    n = 1
    prefix='final-attempt' if STACK_USAGE else 'attempt'
    while (HERE/f'{prefix}-{n:02d}').exists(): n += 1
    out = HERE/f'{prefix}-{n:02d}'; out.mkdir()
    report = dict(configuration='Frozen39sources/Oz/M0plus/soft; int enums except ADC/server bridges',
                  baseline_report_sha256=sha(BASE/'build-report.json'),
                  driver_differences=['arm-none-eabi GCC target is implicit; omit Clang --target',
                                      'omit Clang-only -mfpu=none; retain cortex-m0plus and soft ABI',
                                      'select extracted genuine ARM GNU assembler using -B; same LLD linker/script/libraries'],
                  gcc_version=run([GCC,'--version']),assembler_version=run([ASDIR/'as','--version']),
                  gcc_sha256=sha(GCC),assembler_sha256=sha(ASDIR/'as'),
                  tool_package_provenance=json.loads(Path('/tmp/pwnring-binutils-crosscheck-2.47/provenance.json').read_text()),
                  compile_results=[],production_edits=False,package_created=False,device_actions=0,flash_ready=False)
    result = 1
    try:
        assert sha(BASE/'current-owned.elf')==baseline['strict_link_elf_sha256']
        for name,digest in baseline['inputs_sha256'].items(): assert sha(name)==digest, ('changed input',name)
        source_pins={x['source']:sha(x['source']) for x in baseline['compile_results']}
        report['input_pins_sha256']=baseline['inputs_sha256']
        objects=[]; mapping={}
        for original in baseline['compile_results']:
            cmd=gcc_args(original['command']); old_obj=original['command'][-1]; obj=out/Path(old_obj).name
            cmd[cmd.index('-o')+1]=str(obj)
            cmd[cmd.index('-MF')+1]=str(obj.with_suffix('.d'))
            compiled=run(cmd); compiled['source']=original['source']
            compiled['source_sha256']=source_pins[original['source']]
            compiled['source_stable']=sha(original['source'])==compiled['source_sha256']
            if compiled['returncode']==0:
                compiled['object_sha256']=sha(obj); objects.append(obj); mapping[old_obj]=str(obj)
            report['compile_results'].append(compiled)
        report['compiled_count']=len(objects)
        assert len(objects)==39, 'GCC source compilation failed; see exact diagnostics'
        assert all(x['source_stable'] for x in report['compile_results'])
        flags=gcc_args(baseline['flags'])
        layout,_,_=header_check.prepare(flags,out,run)
        keys=header_check.FIELDS+['xip_mask','enc_mask']
        report['header_layout']=layout
        report['header_layout_matches_clang']=all(layout[k]==baseline['sdk_compiled_header_layout'][k] for k in keys)
        assert report['header_layout_matches_clang']
        shared='''#include <stdint.h>\n#include <stddef.h>\n#include "private_store.h"\n#include "event_queue.h"\n#include "rtl876x_gpio.h"\n#include "profile_server.h"\n#include "owned_ble.h"\n#include "gap_msg.h"\n#include "gap_callback_le.h"\nconst uint32_t values[]={sizeof(struct pwn_private_store),sizeof(runtime_event_queue_storage),offsetof(GPIO_InitTypeDef,GPIO_DebounceTime),sizeof(T_FUN_GATT_SERVICE_CBS),sizeof(T_SERVER_APP_CB_DATA),offsetof(T_SERVER_APP_CB_DATA,event_data),sizeof(T_IO_MSG),sizeof(T_LE_GAP_MSG),sizeof(T_LE_CB_DATA)};\n'''
        bridge='''#include <stdint.h>\n#include <stddef.h>\n#include "profile_server.h"\n#include "adc_lib.h"\nconst uint32_t values[]={sizeof(T_SERVER_APP_CB_DATA),offsetof(T_SERVER_APP_CB_DATA,event_data),sizeof(T_SERVER_CB_TYPE),sizeof(T_SERVER_RESULT),sizeof(T_APP_RESULT),sizeof(ADC_ErrorStatus)};\n'''
        report['public_layouts']={}
        for name,source,count,extra in [('int',shared,9,[]),('bridges',bridge,6,['-fshort-enums'])]:
            a=probe(out,'gcc-'+name,source,[*flags,*extra],count)
            b=probe(out,'clang-'+name,source,[*baseline['flags'],*extra],count)
            assert a['values']==b['values'],(name,a['values'],b['values'])
            report['public_layouts'][name]=dict(gcc=a,clang=b,equal=True)
        link=[]
        for x in baseline['strict_link_result']['command']:
            if x in mapping: link.append(mapping[x])
            elif x.startswith('-Map='): link.append('-Map='+str(out/'current-gcc.map'))
            elif x==str(BASE/'current-owned.elf'): link.append(str(out/'current-owned.elf'))
            else: link.append(x)
        report['strict_link']=run(link)
        assert report['strict_link']['returncode']==0,report['strict_link']['stderr']
        elf=out/'current-owned.elf'
        report['elf_sha256']=sha(elf)
        report['strict_m0_audit']=build.check_executable(elf)
        report['linked_header']=header_check.executable(elf,layout)
        report['reference_headers']=header_check.references(APP.parents[1],layout)
        report['geometry']=dict(gcc=geometry(elf),clang=geometry(BASE/'current-owned.elf'))
        assert all(sha(name)==digest for name,digest in source_pins.items())
        assert all(sha(name)==digest for name,digest in baseline['inputs_sha256'].items())
        report['all_inputs_stable']=True
        frames=[]; unknown=[]; stack_files=[]
        if STACK_USAGE:
            for compiled in report['compile_results']:
                obj=Path(compiled['command'][compiled['command'].index('-o')+1]); usage=obj.with_suffix('.su')
                if not usage.exists():
                    if not compiled['source'].endswith('.S'): unknown.append(dict(source=compiled['source'],reason='no .su file'))
                    continue
                stack_files.append(dict(path=str(usage),sha256=sha(usage)))
                for line in usage.read_text().splitlines():
                    parts=line.split('\t')
                    if len(parts)!=3: unknown.append(dict(source=compiled['source'],line=line)); continue
                    item=dict(location_function=parts[0],bytes=int(parts[1]),qualifier=parts[2],unit=compiled['source'])
                    frames.append(item)
                    if parts[2]!='static': unknown.append(item)
            report['source_stack_usage']=dict(files=stack_files,frames=frames,largest=sorted(frames,key=lambda x:x['bytes'],reverse=True)[:20],dynamic_or_unknown=unknown,limit='SOURCE frames only: SDK archive/ROM/ISR/indirect call stacks and runtime high-water/heap-peak remain unmeasured; not proof of full3584B APPstack safety.')
        snapshot_pins={}; snapshots=[]
        for name,digest in baseline['inputs_sha256'].items():
            data=Path(name).read_bytes();assert hashlib.sha256(data).hexdigest()==digest
            saved=out/'input-snapshots'/name.lstrip('/');saved.parent.mkdir(parents=True,exist_ok=True);saved.write_bytes(data)
            snapshot_pins[str(saved)]=digest;snapshots.append(dict(original=name,snapshot=str(saved),sha256=digest))
        compat=dict(all_sources_compiled=True,post_link_sources_and_headers_stable=True,strict_link_result=report['strict_link'],strict_link_audit=report['strict_m0_audit'],strict_link_elf_sha256=report['elf_sha256'],inputs_sha256=snapshot_pins,snapshot_mapping=snapshots,baseline_original_inputs_sha256=baseline['inputs_sha256'],compiler='GCC12.2.1/GNUas2.47; sameLLDstrictlink',flash_ready=False)
        (out/'build-report-compatible.json').write_text(json.dumps(compat,indent=2)+'\n')
        report['passed']=True; result=0
    except Exception as error:
        report['passed']=False; report['error']=repr(error)
    finally:
        report['driver_sha256']=sha(__file__)
        shutil.copyfile(__file__,out/'driver.py.snapshot')
        (out/'report.json').write_text(json.dumps(report,indent=2)+'\n')
        print(json.dumps(dict(output=str(out),passed=report.get('passed'),compiled=report.get('compiled_count'),error=report.get('error'),elf=report.get('elf_sha256'),flash_ready=False)))
    return result
if __name__=='__main__': sys.exit(main())
