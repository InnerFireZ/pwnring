"""Check actual M0 candidate argument/copy ABI using explicitly synthetic callees."""
import io
from elftools.elf.elffile import ELFFile
from unicorn import Uc,UC_ARCH_ARM,UC_MODE_THUMB,UC_MODE_MCLASS,UC_HOOK_CODE
from unicorn.arm_const import UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_R2,UC_ARM_REG_R3,UC_ARM_REG_SP,UC_ARM_REG_LR,UC_ARM_REG_PC

def check_candidate(run,linker,objects,temp):
    names=['candidate_require_app_io','candidate_require_ordered_producer','candidate_publish_gap_copy','candidate_old_le_callback',
           'candidate_native_stored_level','candidate_native_raw_address','candidate_native_resolve','candidate_native_authenticate',
           'candidate_native_reject_display','candidate_native_reject_input','candidate_native_reject_oob',
           'candidate_native_reject_numeric','candidate_native_reject_just_works','runtime_mark_queue_fault']
    hooks={0x30000+i*16:name for i,name in enumerate(names)}
    image=temp/'candidate-abi-test.elf'
    run([linker,'-Ttext=0x10000','--entry=pwn_candidate_le_capture',
         *[f'--defsym={name}={address|1}' for address,name in hooks.items()],*objects,'-o',image])
    elf=ELFFile(io.BytesIO(image.read_bytes()));symbols={s.name:int(s['st_value']) for s in elf.get_section_by_name('.symtab').iter_symbols()}
    uc=Uc(UC_ARCH_ARM,UC_MODE_THUMB|UC_MODE_MCLASS);uc.mem_map(0,0x40000)
    for section in elf.iter_sections():
        if int(section['sh_flags'])&2 and section['sh_type']!='SHT_NOBITS' and int(section['sh_size']):uc.mem_write(int(section['sh_addr']),section.data())
    app=1;ordered=0;status=0;level=7;address_type=1;width=1;fault=0;published=0;calls=[]
    message=bytes([0,0,5,0,3,1,0,0]);registers=[UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_R2,UC_ARM_REG_R3]
    def hook(cpu,pc,size,ignored):
        nonlocal fault,published
        if pc not in hooks:return
        name=hooks[pc];args=[cpu.reg_read(reg) for reg in registers];a,b,c,d=args;result=0
        if name=='candidate_require_app_io':result=app
        elif name=='candidate_require_ordered_producer':
            assert a!=0x21080 and bytes(cpu.mem_read(a,8))==message
            result=ordered
        elif name=='candidate_publish_gap_copy':
            cpu.mem_write(0x21080,b'\xee'*8)
            assert a!=0x21080 and bytes(cpu.mem_read(a,8))==message
            published+=1;result=1
        elif name=='candidate_old_le_callback':assert [a,b]==[0x55,0x60000000];result=37
        elif name=='runtime_mark_queue_fault':fault+=1
        elif name=='candidate_native_stored_level':
            calls.append(name);assert a==3 and b%4==0 and b!=0x21100
            cpu.mem_write(b,level.to_bytes(width,'little'));result=status
        elif name=='candidate_native_raw_address':
            calls.append(name);assert a==3 and b!=0x21100 and c%4==0 and c!=0x21106
            cpu.mem_write(b,bytes([1,2,3,4,5,6]));cpu.mem_write(c,bytes([address_type]));result=int(status==0)
        elif name=='candidate_native_resolve':
            calls.append(name);assert bytes(cpu.mem_read(a,6))==bytes([0,0,0,0,0,0x40]) and c%4==0 and c!=0x21106
            cpu.mem_write(b,bytes([1,2,3,4,5,0xc0]));cpu.mem_write(c,address_type.to_bytes(width,'little'));result=int(status==0)
        elif name=='candidate_native_authenticate':calls.append(name);assert a==3;result=status
        else:
            calls.append(name);assert a==3
            if name=='candidate_native_reject_input':assert [b,c]==[0,2]
            else:assert b==2
            result=0
        cpu.reg_write(UC_ARM_REG_R0,result);cpu.reg_write(UC_ARM_REG_PC,cpu.reg_read(UC_ARM_REG_LR))
    uc.hook_add(UC_HOOK_CODE,hook)
    cases=0
    def call(name,*args):
        nonlocal cases
        for reg,value in zip(registers,args):uc.reg_write(reg,value)
        uc.reg_write(UC_ARM_REG_SP,0x28000);uc.reg_write(UC_ARM_REG_LR,0x18001)
        uc.emu_start(symbols[name]|1,0x18000,count=10000)
        assert uc.reg_read(UC_ARM_REG_PC)==0x18000 and uc.reg_read(UC_ARM_REG_SP)==0x28000
        cases+=1;return uc.reg_read(UC_ARM_REG_R0)
    def saved_out():uc.mem_write(0x21100,b'\xa5'*7)
    for width in (1,4):
        saved_out();assert call('pwn_candidate_stored_level',3,0x21100)==1 and uc.mem_read(0x21100,1)==b'\x07'
        status=3;saved_out();assert call('pwn_candidate_stored_level',3,0x21100)==0 and uc.mem_read(0x21100,7)==b'\xa5'*7;status=0
        saved_out();assert call('pwn_candidate_resolve',0x21000,0x21100)==0 # not RPA
        uc.mem_write(0x21000,bytes([0,0,0,0,0,0x40]));saved_out()
        assert call('pwn_candidate_resolve',0x21000,0x21100)==1 and bytes(uc.mem_read(0x21100,7))==bytes([1,2,3,4,5,0xc0,1])
        address_type=255;saved_out();assert call('pwn_candidate_resolve',0x21000,0x21100)==0 and uc.mem_read(0x21100,7)==b'\xa5'*7;address_type=1
        uc.mem_write(0x21000,b'\0'*6)
    saved_out();assert call('pwn_candidate_raw_context',3,0x21100)==1 and bytes(uc.mem_read(0x21100,7))==bytes([1,2,3,4,5,6,1])
    address_type=255;saved_out();assert call('pwn_candidate_raw_context',3,0x21100)==0 and uc.mem_read(0x21100,7)==b'\xa5'*7;address_type=1
    assert call('pwn_candidate_auth_wait',3)==1;status=4;assert call('pwn_candidate_auth_wait',3)==0;status=0
    for event in range(6,11):assert call('pwn_candidate_reject_pairing',3,event)==0
    app=0;before=len(calls)
    assert call('pwn_candidate_auth_wait',3)==0 and call('pwn_candidate_reject_pairing',3,10)==255 and len(calls)==before;app=1
    assert call('pwn_candidate_le_capture',0x55,0x60000000)==37
    uc.mem_write(0x21040,(0x21080).to_bytes(4,'little'));uc.mem_write(0x21080,message)
    assert call('pwn_candidate_le_capture',0xb0,0x21040)==0 and fault==1 and not published
    ordered=1;assert call('pwn_candidate_le_capture',0xb0,0x21040)==1 and published==1
    return {'cases':cases,'actual_compiled_m0':True,'native_callees':'synthetic hooks only; no device/ROM calls',
            'b0_word_then_message_copy_verified':True,'enum_staging_alignment_and_failed_outputs_verified':True,
            'reject_reply_registers_verified':True,'source_and_app_guards_unbound':True,'hardware_bound':False}
