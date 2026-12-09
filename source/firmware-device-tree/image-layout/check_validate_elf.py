#!/usr/bin/env python3
"""Temporary ARM fixtures test input validation; none is a production firmware image."""
from pathlib import Path
import hashlib,io,json,shutil,struct,subprocess,tempfile
from elftools.elf.elffile import ELFFile
import validate_elf as validator

HERE=Path(__file__).resolve().parent
ROOT=validator.ROOT
LLD=ROOT/'analysis/hid-project/tools/lld/usr/lib/llvm-21/bin/ld.lld'
PRODUCTION=HERE.parent/'runtime-port/build/r11c-runtime-production-prep-m0.o'

def main():
    rejected=[]
    production_before=PRODUCTION.read_bytes()
    stock_before=validator.STOCK.read_bytes()
    with tempfile.TemporaryDirectory(prefix='r11c-elf-input-',dir='/tmp') as directory:
        d=Path(directory)
        source=d/'fixture.s'
        source.write_text('''.syntax unified
.cpu cortex-m0plus
.thumb
.section .text,"ax",%progbits
.global _start
.type _start,%function
.thumb_func
_start:
 nop
 bx lr
.size _start,.-_start
.section .rodata,"a",%progbits
.word 0x12345678
.section .bss.pwn_event_queue,"aw",%nobits
.balign 4
.global runtime_event_queue_storage
.type runtime_event_queue_storage,%object
runtime_event_queue_storage:
.space 600
.size runtime_event_queue_storage,.-runtime_event_queue_storage
''')
        obj=d/'fixture.o'
        subprocess.run([shutil.which('clang'),'--target=arm-none-eabi','-mcpu=cortex-m0plus','-mthumb','-c',str(source),'-o',str(obj)],check=True,capture_output=True,timeout=30)
        def link(name,flash=0x8471cc,queue=0x20e87c,extra='',inputs=None,options=()):
            script=d/(name+'.ld');output=d/(name+'.elf')
            script.write_text('PHDRS { flash PT_LOAD FLAGS(5); ram PT_LOAD FLAGS(6); }\n'
                'SECTIONS { .text '+hex(flash)+' : { *(.text*) } :flash\n'
                '.rodata : { *(.rodata*) } :flash\n'
                '.bss.pwn_event_queue '+hex(queue)+' (NOLOAD) : { *(.bss.pwn_event_queue) } :ram\n'
                +extra+'\n.ARM.attributes 0 : { *(.ARM.attributes) } }\n')
            subprocess.run([str(LLD),'-T',str(script),'--entry=_start',*options,*map(str,inputs or [obj]),'-o',str(output)],check=True,capture_output=True,timeout=30)
            return output
        def reject(name,path,reason):
            try:validator.validate(path)
            except ValueError as error:
                assert reason in str(error),(name,str(error),reason)
                rejected.append(name)
                return str(error)
            raise AssertionError('Accepted '+name)
        valid=link('valid')
        report=validator.validate(valid)
        assert report['input_layout_valid'] and report['instructions_checked']==2
        assert report['queue_address']=='0x20e87c' and report['flash_start']=='0x8471cc'
        assert not report['flash_ready'] and not report['boot_loader_proven'] and not report['hardware_proven']
        blob=valid.read_bytes();elf=ELFFile(io.BytesIO(blob))
        indices={s.name:i for i,s in enumerate(elf.iter_sections())}
        def mutate(name,offset,fmt,value):
            changed=bytearray(blob);struct.pack_into(fmt,changed,offset,value)
            path=d/(name+'.elf');path.write_bytes(changed);return path
        def field(name,section,offset,value):
            return mutate(name,elf['e_shoff']+indices[section]*elf['e_shentsize']+offset,'<I',value)
        for name,payload in [('not_elf',b'no ELF'),('truncated',blob[:52]),('short_section_data',blob[:-1])]:
            path=d/(name+'.elf');path.write_bytes(payload);reject(name,path,'')
        reject('relocatable',obj,'Require ET_EXEC')
        reject('wrong_machine',mutate('wrong_machine',18,'<H',3),'ELF32 little-endian ARM')
        reject('wrong_endianness',mutate('wrong_endianness',5,'B',2),'')
        reject('non_thumb_entry',mutate('non_thumb_entry',24,'<I',elf['e_entry']&~1),'Entry must be Thumb')
        reject('missing_symbols',field('missing_symbols','.symtab',4,1),'complete symbol table')
        reject('missing_cpu_attributes',field('missing_cpu_attributes','.ARM.attributes',4,1),'Require ARM CPU attributes')
        reject('dynamic_metadata',field('dynamic_metadata','.rodata',4,6),'dynamic loader metadata')
        reject('dynamic_loader',mutate('dynamic_loader',elf['e_phoff'],'<I',3),'Dynamic loader/TLS')
        reject('flash_underflow',link('flash_underflow',flash=0x8471c8),'outside flash/private RAM')
        reject('flash_overflow',link('flash_overflow',flash=0x849ffc),'outside flash/private RAM')
        reject('queue_misplaced',link('queue_misplaced',queue=0x20e880),'Queue must be a real')
        reject('ram_underflow',link('ram_underflow',queue=0x20e02c),'outside flash/private RAM')
        reject('ram_overflow',link('ram_overflow',extra='.overflow 0x20ebfc (NOLOAD) : { . += 8; } :ram'),'outside flash/private RAM')
        reject('initialized_ram',field('initialized_ram','.bss.pwn_event_queue',4,1),'')
        reject('writable_flash',field('writable_flash','.text',8,7),'read-only initialized')
        reject('section_offset_overflow',field('section_offset_overflow','.text',16,0xfffffff0),'Section file range')
        reject('section_alignment',field('section_alignment','.text',32,3),'flags/alignment')
        reject('tls_section',field('tls_section','.text',8,0x406),'flags/alignment')
        reject('load_overflow',mutate('load_overflow',elf['e_phoff']+20,'<I',0xffffffff),'Load segment outside')
        reject('load_address_mismatch',mutate('load_address_mismatch',elf['e_phoff']+12,'<I',0x8471c8),'Invalid load segment')
        changed=bytearray(blob);text=elf.get_section_by_name('.text');changed[text['sh_offset']:text['sh_offset']+4]=bytes.fromhex('40f20100')
        thumb2=d/'thumb2.elf';thumb2.write_bytes(changed);reject('thumb2_code',thumb2,'Instruction outside existing v6-M')
        attributes=elf.get_section_by_name('.ARM.attributes');attrs=bytearray(attributes.data())
        arch=attrs.index(bytes([6,12]));attrs[arch+1]=10
        changed=bytearray(blob);changed[attributes['sh_offset']:attributes['sh_offset']+len(attrs)]=attrs
        wrong_cpu=d/'wrong_cpu.elf';wrong_cpu.write_bytes(changed);reject('wrong_cpu',wrong_cpu,'Require v6-M/v6S-M')
        unresolved_source=d/'unresolved.s';unresolved_source.write_text(source.read_text()+'\n.section .rodata,"a",%progbits\n.word missing_port\n')
        unresolved_obj=d/'unresolved.o'
        subprocess.run([shutil.which('clang'),'--target=arm-none-eabi','-mcpu=cortex-m0plus','-mthumb','-c',str(unresolved_source),'-o',str(unresolved_obj)],check=True,capture_output=True,timeout=30)
        unresolved=link('unresolved',inputs=[unresolved_obj],options=('--unresolved-symbols=ignore-all',))
        reject('unresolved_symbols',unresolved,'Undefined/common symbols: missing_port')
        reject('retained_relocations',link('retained_relocations',inputs=[unresolved_obj],options=('--unresolved-symbols=ignore-all','--emit-relocs')),'Relocations')
        production_reason=reject('actual_production_object',PRODUCTION,'Require ET_EXEC; got ET_REL')
        actual=ELFFile(io.BytesIO(production_before))
        missing=sorted(s.name for s in actual.get_section_by_name('.symtab').iter_symbols() if s.name and s['st_shndx']=='SHN_UNDEF')
    assert PRODUCTION.read_bytes()==production_before and validator.STOCK.read_bytes()==stock_before
    print(json.dumps({'valid_temporary_linked_fixture':True,'rejected_cases':rejected,
        'production_object_rejection':production_reason,'production_object_sha256':hashlib.sha256(production_before).hexdigest(),
        'production_undefined_symbols':missing,'temporary_fixtures_removed':True,'production_image_created':False,'flash_ready':False},indent=2))

if __name__=='__main__':main()
