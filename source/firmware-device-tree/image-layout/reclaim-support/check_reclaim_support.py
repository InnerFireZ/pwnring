#!/usr/bin/env python3
"""Temporary synthetic-stock regression; no caller-selected production range is enabled."""
from pathlib import Path
import contextlib,hashlib,io,json,shutil,struct,subprocess,tempfile
from elftools.elf.elffile import ELFFile
from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB,CS_MODE_MCLASS
import prototype
from check_link_current import ASSEMBLY

HERE=Path(__file__).resolve().parent
LAYOUT=HERE.parent
ROOT=prototype.production_metadata.ROOT
LLD=ROOT/'analysis/hid-project/tools/lld/usr/lib/llvm-21/bin/ld.lld'
START=0x828800
BEFORE=bytes.fromhex('00bf')*32
SERVICE='pwn_stock17_services_initialize'


def main():
    production=prototype.production_metadata.STOCK.read_bytes()
    assert hashlib.sha256(production).hexdigest()==prototype.production_metadata.PIN
    guarded=[LAYOUT/name for name in ('current-ring.ld','validate_elf.py','reviewed_patches.py','assemble_current.py','metadata.py')]
    source_pins={str(p):hashlib.sha256(p.read_bytes()).hexdigest() for p in guarded}
    rejected=[];suites={}
    def reject(name,action):
        try:action()
        except ValueError:rejected.append(name)
        else:raise AssertionError('Accepted '+name)
    with tempfile.TemporaryDirectory(prefix='r11c-reclaim-fixture-',dir='/tmp') as directory:
        d=Path(directory);stock=d/'SYNTHETIC-STOCK-ONLY.bin';original=bytearray(production)
        offset=START-0x826000+0x50;original[offset:offset+len(BEFORE)]=BEFORE;original=bytes(original)
        stock.write_bytes(original);pin=hashlib.sha256(original).hexdigest();assert pin!=prototype.production_metadata.PIN
        defaults=prototype.fixture_packager(stock,pin)
        enabled=prototype.fixture_packager(stock,pin,[(START,BEFORE)])
        def compile_fixture(name,kind='valid',address=START,extra='',options=()):
            source=d/(name+'.s');obj=d/(name+'.o');script=d/(name+'.ld');output=d/(name+'.elf')
            text=ASSEMBLY
            for symbol in sorted({n for _,_,n in prototype.production_patches.CALLS}-{'pwn_stock17_ram_initialize'}):
                if symbol==SERVICE and kind=='middle':
                    text+='\n.section .text.reclaim,"ax",%progbits\n.thumb_func\nservice_base:\n bl service_base\n.global '+SERVICE+'\n.type '+SERVICE+',%function\n.thumb_set '+SERVICE+',service_base+2\n.size '+SERVICE+',2\n'
                    continue
                section='.text' if symbol!=SERVICE or kind=='append_only' else '.text.reclaim'
                body='nop\n bx lr' if symbol==SERVICE else 'bx lr'
                if symbol==SERVICE and kind=='literal':body='.word 0x47704770'
                text+='\n.section '+section+',"ax",%progbits\n.global '+symbol+'\n.type '+symbol+',%function\n.thumb_func\n'+symbol+':\n '+body+'\n.size '+symbol+',.-'+symbol+'\n'
            text+=extra;source.write_text(text)
            subprocess.run([shutil.which('clang'),'--target=arm-none-eabi','-mcpu=cortex-m0plus','-mthumb','-c',str(source),'-o',str(obj)],check=True,capture_output=True,timeout=30)
            script.write_text('PHDRS { reclaimed PT_LOAD FLAGS(5); flash PT_LOAD FLAGS(5); ram PT_LOAD FLAGS(6); }\n'
                'SECTIONS { .text.reclaim '+hex(address)+' : { *(.text.reclaim) } :reclaimed\n'
                '.text 0x8471cc : { *(.text*) } :flash\n.rodata : { *(.rodata*) } :flash\n'
                '.bss.pwn_event_queue 0x20e87c (NOLOAD) : { *(.bss.pwn_event_queue) } :ram\n'
                '.ARM.attributes 0 : { *(.ARM.attributes) } }\n')
            subprocess.run([str(LLD),'-T',str(script),'--entry=pwn_stock17_ram_initialize',*options,str(obj),'-o',str(output)],check=True,capture_output=True,timeout=30)
            return output.read_bytes()
        valid=compile_fixture('valid')
        validation=enabled.validator.validate_bytes(valid);plan=enabled.planner.from_bytes(valid)
        image,report=enabled.assembler.assemble(valid)
        assert enabled.assembler.verify(image,valid)==report and validation['input_layout_valid']
        assert len(plan['reviewed_patches'])==len(prototype.production_patches.CALLS)+len(prototype.production_patches.FIXED_PATCHES)==23
        assert not report['install_approved'] and not report['complete_activation_manifest'] and not report['flash_ready']
        service=next(p for p in plan['reviewed_patches'] if p['purpose']==SERVICE)
        md=Cs(CS_ARCH_ARM,CS_MODE_THUMB|CS_MODE_MCLASS)
        branch=list(md.disasm(bytes.fromhex(service['replacement']),int(service['address'],16)))
        assert len(branch)==1 and branch[0].mnemonic=='bl' and branch[0].op_str=='#0x828800'
        assert image[offset:offset+4]==bytes.fromhex('00bf7047') and image[offset+4:offset+64]==BEFORE[4:]
        allowed=set(range(4,16))|set(range(0x56,0x5c))|{i for at in enabled.metadata.VERSION_OFFSETS for i in range(at,at+7)}|set(range(offset,offset+4))
        for patch in plan['reviewed_patches']:
            at=int(patch['package_offset'],16);allowed.update(range(at,at+len(bytes.fromhex(patch['replacement']))))
        assert all(a==b or index in allowed for index,(a,b) in enumerate(zip(original,image)))
        append_only=compile_fixture('append-only',kind='append_only')
        plain,_=defaults.assembler.assemble(append_only);permitted,_=enabled.assembler.assemble(append_only)
        assert plain==permitted and defaults.validator.validate_bytes(append_only)['input_layout_valid']
        reject('default_still_rejects_reclaimed_ELF',lambda:defaults.validator.validate_bytes(valid))
        reject('production_validator_still_rejects_reclaimed_ELF',lambda:prototype.production_patches.validate_bytes(valid))
        reject('production_range_enablement_forbidden',lambda:prototype.fixture_packager(prototype.production_metadata.STOCK,prototype.production_metadata.PIN,[(START,production[offset:offset+64])]))
        reject('whole_stock_sha',lambda:prototype.fixture_packager(stock,'0'*64,[(START,BEFORE)]))
        reject('original_range_bytes',lambda:prototype.fixture_packager(stock,pin,[(START,b'\xff'*64)]))
        reject('overlapping_ranges',lambda:prototype.fixture_packager(stock,pin,[(START,BEFORE),(START+2,BEFORE[2:])]))
        reject('header_range',lambda:prototype.fixture_packager(stock,pin,[(0x8263fc,original[0x44c:0x454])]))
        hook_offset=0x826708-0x826000+0x50
        reject('existing_hook_overlap',lambda:prototype.fixture_packager(stock,pin,[(0x826708,original[hook_offset:hook_offset+4])]))
        version_at=enabled.metadata.VERSION_OFFSETS[1]
        reject('version_metadata_overlap',lambda:prototype.fixture_packager(stock,pin,[(0x826000+version_at-0x50,original[version_at:version_at+8])]))
        reject('odd_range',lambda:prototype.fixture_packager(stock,pin,[(START+1,BEFORE[:-2])]))
        reject('unapproved_original_section',lambda:enabled.assembler.assemble(compile_fixture('outside',address=START-4)))
        reject('range_overflow',lambda:enabled.assembler.assemble(compile_fixture('overflow',extra='\n.section .text.reclaim,"ax",%progbits\n.space 64\n')))
        reject('literal_hook_target',lambda:enabled.planner.from_bytes(compile_fixture('literal',kind='literal')))
        reject('middle_instruction_hook_target',lambda:enabled.planner.from_bytes(compile_fixture('middle',kind='middle')))
        elf=ELFFile(io.BytesIO(valid));section=elf.get_section_by_name('.text.reclaim')
        bad=bytearray(valid);bad[section['sh_offset']:section['sh_offset']+4]=bytes.fromhex('40f20100')
        reject('unsupported_instruction',lambda:enabled.validator.validate_bytes(bytes(bad)))
        bad_entry=bytearray(valid);struct.pack_into('<I',bad_entry,24,elf['e_entry']&~1)
        reject('non_thumb_entry',lambda:enabled.validator.validate_bytes(bytes(bad_entry)))
        unresolved=compile_fixture('unresolved',extra='\n.section .rodata,"a",%progbits\n.word missing_real_port\n',options=('--unresolved-symbols=ignore-all',))
        reject('unresolved_symbol',lambda:enabled.validator.validate_bytes(unresolved))
        def reseal(data):
            data=bytearray(data);struct.pack_into('<H',data,0x56,enabled.metadata.crc16(data[0x450:]));struct.pack_into('<I',data,12,sum(data[80:])&0xffffffff);return bytes(data)
        for label,at in [('other_stock',0x1000),('unused_bytes_inside_pin',offset+20),('reclaimed_code',offset),('append',len(original))]:
            bad=bytearray(image);bad[at]^=1;bad=reseal(bad)
            reject('rechecksummed_'+label,lambda bad=bad:enabled.assembler.verify(bad,valid))
        changed=bytearray(original);changed[offset+10]^=1;stock.write_bytes(changed)
        reject('stock_mutation_after_policy_creation',lambda:enabled.assembler.assemble(valid));stock.write_bytes(original)
        # Reuse the original suites without writing their ordinary receipts.
        imports={
            'check_link_current.py': [("HERE/'link-checks.json'","_receipt_dir/'link-checks.json'",1)],
            'check_validate_elf.py': [('import validate_elf as validator','',1)],
            'check_reviewed_patches.py': [('import reviewed_patches as patches','',1),("Path(__file__).parent/'reviewed-patch-checks.json'","_receipt_dir/'reviewed-patch-checks.json'",1)],
            'check_assembly.py': [('import assemble_current as assembly','',1),('import link_current,reviewed_patches,metadata','import link_current',1),("HERE/'assembly-checks.json'","_receipt_dir/'assembly-checks.json'",1)],
        }
        for name,edits in imports.items():
            module=prototype.copied_module('fixture_'+name[:-3],LAYOUT/name,edits,{'validator':defaults.validator,'patches':defaults.planner,'assembly':defaults.assembler,'reviewed_patches':defaults.planner,'metadata':defaults.metadata,'_receipt_dir':d})
            out=io.StringIO()
            with contextlib.redirect_stdout(out):module.main()
            suites[name]=json.loads(out.getvalue())
        assert stock.read_bytes()==original
    assert prototype.production_metadata.STOCK.read_bytes()==production
    assert all(hashlib.sha256(Path(path).read_bytes()).hexdigest()==pin for path,pin in source_pins.items())
    result={'fixture_only':True,'synthetic_stock_sha256':pin,'production_stock_sha256':hashlib.sha256(production).hexdigest(),
            'synthetic_reclaim_range':{'start':hex(START),'bytes':len(BEFORE),'expected_hex':BEFORE.hex()},
            'reclaimed_branch_independently_decoded':True,'fixture_append_only_mode_preserved':True,'rejected_cases':rejected,
            'existing_suite_results':suites,'production_sources_unchanged':source_pins,'temporary_artifacts_removed':True,
            'additional_qualified_production_ranges':[],'caller_selected_production_reclaim_enabled':False,'install_approved':False,'flash_ready':False}
    (HERE/'checks.json').write_text(json.dumps(result,indent=2)+'\n')
    print(json.dumps({'synthetic_reclaim_fixture':'passed','own_rejected_cases':len(rejected),'existing_suites_passed':list(suites),'caller_selected_production_reclaim_enabled':False,'flash_ready':False}))

if __name__=='__main__':main()
