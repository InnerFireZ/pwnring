#!/usr/bin/env python3
"""Compile fixed helpers and exercise actual bytes in pinned native menu callers."""
from pathlib import Path
import hashlib,importlib.util,io,json,re,shutil,subprocess,sys,tempfile
from elftools.elf.elffile import ELFFile
from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB,CS_MODE_MCLASS
HERE=Path(__file__).resolve().parent
BASE=HERE.parents[1]
SOURCE=HERE/'stock17_menu.c'
SELECT='PWNRING_SELECT_STOCK17_MENU_ABI';REMOVE='PWNRING_NO_HEART_MENU'
sys.dont_write_bytecode=True
spec=importlib.util.spec_from_file_location('fixed_menu_source_proof',BASE/'pulse-removal-review/menu-check.py')
proof=importlib.util.module_from_spec(spec);spec.loader.exec_module(proof)

def run(args):
    result=subprocess.run(list(map(str,args)),capture_output=True,text=True,timeout=60)
    if result.returncode:raise RuntimeError(result.stdout+result.stderr)
    return result.stdout.strip()

def check_compiled(obj):
    association=proof.identity()
    elf=ELFFile(io.BytesIO(Path(obj).read_bytes()))
    assert elf.elfclass==32 and elf.little_endian and elf['e_machine']=='EM_ARM' and elf['e_type']=='ET_REL'
    symbols=list(elf.get_section_by_name('.symtab').iter_symbols())
    assert not [s.name for s in symbols if s.name and s['st_shndx']=='SHN_UNDEF']
    assert not any(s['sh_flags']&3==3 and s['sh_size'] for s in elf.iter_sections())
    assert not any(s['sh_type'] in ('SHT_REL','SHT_RELA') and s['sh_size'] and elf.get_section(s['sh_info'])['sh_flags']&4 for s in elf.iter_sections())
    functions={}
    for name,wanted in (('pwn_stock17_menu_next',proof.INCREMENT),('pwn_stock17_menu_restore',proof.RESTORE)):
        matches=[s for s in symbols if s.name==name];assert len(matches)==1
        s=matches[0];assert s['st_value']&1 and s['st_size']==len(wanted)
        section=elf.get_section(s['st_shndx']);offset=(s['st_value']&~1)-section['sh_addr']
        code=section.data()[offset:offset+s['st_size']];assert code==wanted,(name,code.hex())
        instructions=list(Cs(CS_ARCH_ARM,CS_MODE_THUMB|CS_MODE_MCLASS).disasm(code,0))
        assert sum(i.size for i in instructions)==len(code) and all(i.size==2 for i in instructions)
        assert instructions[-1].mnemonic=='bx' and instructions[-1].op_str=='lr'
        functions[name]={'bytes':len(code),'code':code.hex(),'instructions':[i.mnemonic+' '+i.op_str for i in instructions]}
    # Feed extracted compiled bytes to the native caller fixture, not hand-coded substitutes.
    proof.INCREMENT=bytes.fromhex(functions['pwn_stock17_menu_next']['code'])
    proof.RESTORE=bytes.fromhex(functions['pwn_stock17_menu_restore']['code'])
    raw=proof.stock.ORIGINAL.read_bytes();proof.qualify(raw);proof.stock.validate(raw)
    ram,overlay,_=proof.stock.initialize(raw);comparison=proof.compare(raw,ram,overlay)
    assert hashlib.sha256(proof.stock.ORIGINAL.read_bytes()).hexdigest()==proof.PIN
    unwind=sum(s['sh_size'] for s in elf.iter_sections() if s.name.startswith('.ARM.exidx'))
    return {'heart_identity_proof':association,'functions':functions,'native_caller_checks':comparison,'code_bytes':26,'cantunwind_bytes':unwind,
            'writable_allocated_bytes':0,'undefined_symbols':[],'executable_relocations':False}

def main():
    compiler=shutil.which('clang');assert compiler
    flags=[compiler,'--target=arm-none-eabi','-mcpu=cortex-m0plus','-mthumb','-mfloat-abi=soft',
      '-std=c11','-Oz','-ffreestanding','-fno-builtin','-fno-stack-protector','-fno-unwind-tables',
      '-fno-asynchronous-unwind-tables','-ffunction-sections','-fdata-sections','-Wall','-Wextra','-Werror']
    refusals=0
    with tempfile.TemporaryDirectory(prefix='r11c-compiled-menu-',dir='/tmp') as d:
        obj=Path(d)/'stock17-menu.o'
        for selected in ([],['-D'+SELECT],['-D'+REMOVE]):
            p=subprocess.run([*flags,*selected,'-c',str(SOURCE),'-o',str(obj)],capture_output=True,text=True,timeout=30)
            assert p.returncode and ('Select only' in p.stderr or 'Explicit heart-menu' in p.stderr);refusals+=1
        run([*flags,'-D'+SELECT,'-D'+REMOVE,'-c',SOURCE,'-o',obj]);result=check_compiled(obj)
        attributes=run(['readelf','-A',obj]);assert re.search(r'Tag_CPU_arch:\s+v6S-M\b',attributes) and re.search(r'Tag_THUMB_ISA_use:\s+Thumb-1\b',attributes)
        result['object_sha256']=hashlib.sha256(obj.read_bytes()).hexdigest()
    report={'original_sha256':proof.PIN,'compile_guards':[SELECT,REMOVE],'unselected_compile_rejections':refusals,
      'arm':result,'source_sha256':{p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in (SOURCE,Path(__file__))},
      'menu_fixture_sha256':hashlib.sha256((BASE/'pulse-removal-review/menu-check.py').read_bytes()).hexdigest(),
      'heart_page_identity_qualified':True,'production_adopted':False,'new_ram_bytes':0,'firmware_image_created':False,'flash_ready':False}
    (HERE/'menu-source-checks.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps({'compiled_menu_comparisons':result['native_caller_checks']['original_candidate_comparisons'],
      'code_bytes':result['code_bytes'],'cantunwind_bytes':result['cantunwind_bytes'],'compile_rejections':refusals,
      'heart_page_identity_qualified':True,'flash_ready':False}))
if __name__=='__main__':main()
