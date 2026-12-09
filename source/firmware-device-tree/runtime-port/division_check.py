"""Execute the actual two M0 EABI entrypoints; no controller/ROM assumptions."""
import hashlib, io, random
from elftools.elf.elffile import ELFFile
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_MODE_MCLASS, UC_HOOK_CODE
from unicorn.arm_const import UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_SP, UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_R4, UC_ARM_REG_R5, UC_ARM_REG_R6, UC_ARM_REG_R7, UC_ARM_REG_R8, UC_ARM_REG_R9, UC_ARM_REG_R10, UC_ARM_REG_R11

def check_division(run, compiler, flags, linker, source, temp,object_path=None,definitions=(),native_stock=None):
    obj=temp/'division-m0.o';image=temp/'division-abi-test.elf'
    if object_path is None:run([*flags,'-c',source,'-o',obj])
    else:obj=object_path
    elf=ELFFile(io.BytesIO(obj.read_bytes()))
    assert not [s.name for s in elf.get_section_by_name('.symtab').iter_symbols() if s.name.startswith('__aeabi_') and s['st_shndx']=='SHN_UNDEF'], 'Recursive/unbound division helper'
    run([linker,'-Ttext=0x10000','--entry=__aeabi_uidivmod',*definitions,obj,'-o',image])
    elf=ELFFile(io.BytesIO(image.read_bytes()));symbols={s.name:int(s['st_value']) for s in elf.get_section_by_name('.symtab').iter_symbols()}
    uc=Uc(UC_ARCH_ARM,UC_MODE_THUMB|UC_MODE_MCLASS);uc.mem_map(0,0x40000);uc.mem_map(0x20000000,0x10000)
    native_calls=[]
    if native_stock is not None:
        raw=native_stock.read_bytes();assert hashlib.sha256(raw).hexdigest()=='2d0f480efde36a17bdd1896020fff2a4f2b3105da72077b1d0b9664a29aaf1c2'
        uc.mem_map(0x820000,0x30000);uc.mem_write(0x826400,raw[0x450:])
        def native_entry(cpu,address,size,ignored):
            assert cpu.reg_read(UC_ARM_REG_R1)!=0,'Zero denominator reached the native fault path'
            native_calls.append(1)
        uc.hook_add(UC_HOOK_CODE,native_entry,begin=0x83d57e,end=0x83d57e)
    for section in elf.iter_sections():
        if int(section['sh_flags'])&2 and section['sh_type']!='SHT_NOBITS' and int(section['sh_size']):uc.mem_write(int(section['sh_addr']),section.data())
    boundary=[0,1,2,3,7,8,15,16,31,32,63,64,127,128,255,256,65535,65536,0x7fffffff,0x80000000,0xfffffffe,0xffffffff]
    pairs=[(a,b) for a in boundary for b in boundary]
    rng=random.Random(0x50574e31);pairs.extend((rng.getrandbits(32),rng.getrandbits(32)) for _ in range(2048))
    saved=[UC_ARM_REG_R4,UC_ARM_REG_R5,UC_ARM_REG_R6,UC_ARM_REG_R7,UC_ARM_REG_R8,UC_ARM_REG_R9,UC_ARM_REG_R10,UC_ARM_REG_R11]
    for name in ('__aeabi_uidivmod','__aeabi_uidiv'):
        for a,b in pairs:
            uc.reg_write(UC_ARM_REG_R0,a);uc.reg_write(UC_ARM_REG_R1,b);uc.reg_write(UC_ARM_REG_SP,0x20008000);uc.reg_write(UC_ARM_REG_LR,0x18001)
            for i,reg in enumerate(saved):uc.reg_write(reg,0xa5000000+i)
            uc.emu_start(symbols[name]|1,0x18000,count=4000)
            assert uc.reg_read(UC_ARM_REG_PC)==0x18000, (name,a,b,'instruction budget')
            quotient,remainder=divmod(a,b) if b else (0xffffffff,a)
            assert uc.reg_read(UC_ARM_REG_R0)==quotient,(name,a,b,'R0 quotient')
            if name=='__aeabi_uidivmod':assert uc.reg_read(UC_ARM_REG_R1)==remainder,(name,a,b,'R1 remainder')
            assert uc.reg_read(UC_ARM_REG_SP)==0x20008000
            assert all(uc.reg_read(reg)==0xa5000000+i for i,reg in enumerate(saved))
    if native_stock is not None:assert len(native_calls)==2*sum(b!=0 for a,b in pairs)
    return {'cases_per_entrypoint':len(pairs),'entrypoints':2,'actual_m0_emulation':True,'quotient_r0_remainder_r1_verified':True,'no_undefined_helpers':True,'callee_saved_registers_and_sp_preserved':True,'zero_denominator':'explicit quotient UINT32_MAX/remainder numerator; runtime initializes clock only for verified frequency 32000/32768',
            'native_stock_entry':'0x83d57e' if native_stock is not None else None,'native_nonzero_cases':len(native_calls),
            'native_stock_body_executed_without_substitution':native_stock is not None}
