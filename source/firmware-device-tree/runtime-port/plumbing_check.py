"""Actual ARMv6-M PRIMASK/private-store/queue checks; no device addresses."""
import io
from elftools.elf.elffile import ELFFile
from unicorn import Uc,UC_ARCH_ARM,UC_MODE_THUMB,UC_MODE_MCLASS,UC_HOOK_CODE
from unicorn.arm_const import UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_R2,UC_ARM_REG_R3,UC_ARM_REG_SP,UC_ARM_REG_LR,UC_ARM_REG_PC,UC_ARM_REG_PRIMASK,UC_ARM_REG_R4,UC_ARM_REG_R5,UC_ARM_REG_R6,UC_ARM_REG_R7,UC_ARM_REG_R8,UC_ARM_REG_R9,UC_ARM_REG_R10,UC_ARM_REG_R11

def check_plumbing(run,linker,objects,temp,definitions=()):
    image=temp/'plumbing-abi-test.elf'
    run([linker,'-Ttext=0x10000','--entry=runtime_irq_lock','--defsym=runtime_private_store_port=0x50001',
         '--defsym=runtime_queue_wakeup_request=0x50011',*definitions,*objects,'-o',image])
    elf=ELFFile(io.BytesIO(image.read_bytes()));symbols={s.name:int(s['st_value']) for s in elf.get_section_by_name('.symtab').iter_symbols()}
    uc=Uc(UC_ARCH_ARM,UC_MODE_THUMB|UC_MODE_MCLASS);uc.mem_map(0,0x100000)
    for section in elf.iter_sections():
        if int(section['sh_flags'])&2 and section['sh_type']!='SHT_NOBITS' and int(section['sh_size']):uc.mem_write(int(section['sh_addr']),section.data())
    private=0x60000;state=private+16;queue=symbols['runtime_event_queue_storage'];port_ok=0;wake_masks=[];cases=0
    def hook(cpu,address,size,ignored):
        assert address!=0x90000,'Unexpected unbound port in final-object fixture'
        if address in (0x50000,0x50010):
            if address==0x50000:result=private if port_ok else 0
            else:wake_masks.append(cpu.reg_read(UC_ARM_REG_PRIMASK));result=1
            cpu.reg_write(UC_ARM_REG_R0,result);cpu.reg_write(UC_ARM_REG_PC,cpu.reg_read(UC_ARM_REG_LR))
    uc.hook_add(UC_HOOK_CODE,hook)
    regs=[UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_R2,UC_ARM_REG_R3]
    saved=[UC_ARM_REG_R4,UC_ARM_REG_R5,UC_ARM_REG_R6,UC_ARM_REG_R7,UC_ARM_REG_R8,UC_ARM_REG_R9,UC_ARM_REG_R10,UC_ARM_REG_R11]
    def call(name,*args):
        nonlocal cases
        for reg,value in zip(regs,args):uc.reg_write(reg,value)
        for i,reg in enumerate(saved):uc.reg_write(reg,0xa5000000+i)
        uc.reg_write(UC_ARM_REG_SP,0x80000);uc.reg_write(UC_ARM_REG_LR,0x18001)
        uc.emu_start(symbols[name]|1,0x18000,count=50000)
        assert uc.reg_read(UC_ARM_REG_PC)==0x18000 and uc.reg_read(UC_ARM_REG_SP)==0x80000
        assert all(uc.reg_read(reg)==0xa5000000+i for i,reg in enumerate(saved))
        cases+=1;return uc.reg_read(UC_ARM_REG_R0)
    for mask in (0,1):
        uc.reg_write(UC_ARM_REG_PRIMASK,mask)
        assert call('runtime_irq_lock')==mask and uc.reg_read(UC_ARM_REG_PRIMASK)==1
        call('runtime_irq_unlock',mask);assert uc.reg_read(UC_ARM_REG_PRIMASK)==mask
    uc.reg_write(UC_ARM_REG_PRIMASK,0);outer=call('runtime_irq_lock');inner=call('runtime_irq_lock');assert (outer,inner)==(0,1)
    call('runtime_irq_unlock',inner);assert uc.reg_read(UC_ARM_REG_PRIMASK)==1
    call('runtime_irq_unlock',outer);assert uc.reg_read(UC_ARM_REG_PRIMASK)==0
    assert call('runtime_anchor_port')==0 and call('runtime_malloc',2108)==0
    uc.mem_write(private-4,b'\x5a'*4+bytes(2124)+b'\x5a'*4)
    uc.mem_write(queue,bytes(600));uc.mem_write(private+32,b'\x01');before=bytes(uc.mem_read(private,2124))
    assert call('pwn_private_initialize',private)==0 and bytes(uc.mem_read(private,2124))==before
    uc.mem_write(private,bytes(2124));uc.mem_write(queue+584,(1).to_bytes(4,'little'))
    assert call('pwn_private_initialize',private)==0
    uc.mem_write(queue,bytes(600));uc.reg_write(UC_ARM_REG_PRIMASK,1)
    assert call('pwn_private_initialize',private)==1 and uc.reg_read(UC_ARM_REG_PRIMASK)==1
    assert call('pwn_private_initialize',private)==0;port_ok=1
    assert call('runtime_anchor_port')==private and call('runtime_malloc',2107)==0
    assert call('runtime_malloc',2108)==state and call('runtime_malloc',2108)==0
    call('runtime_free',state+4);assert call('runtime_malloc',2108)==0
    call('runtime_free',state);assert call('runtime_malloc',2108)==state
    uc.mem_write(private,(0x50574e31).to_bytes(4,'little')+state.to_bytes(4,'little'))
    before=bytes(uc.mem_read(private,2124));call('runtime_free',state)
    assert bytes(uc.mem_read(private,2124))==before and call('runtime_malloc',2108)==0
    assert bytes(uc.mem_read(private-4,4))==b'\x5a'*4 and bytes(uc.mem_read(private+2124,4))==b'\x5a'*4
    for mask in (0,1):
        uc.mem_write(queue,bytes(600));event=bytes(36);uc.mem_write(0x65000,event);uc.reg_write(UC_ARM_REG_PRIMASK,mask)
        assert call('event_queue_push',queue,0x65000)==1 and wake_masks[-1]==mask and uc.reg_read(UC_ARM_REG_PRIMASK)==mask
        assert call('event_queue_pop',queue,0x65080)==1 and bytes(uc.mem_read(0x65080,36))==event and uc.reg_read(UC_ARM_REG_PRIMASK)==mask
    return {'cases':cases,'actual_m0_primask':True,'nested_saved_mask_verified':True,'actual_queue_wake_mask_verified':True,
            'private_arm_bytes':2124,'private_state_offset':16,'state_bytes':2108,'private_metadata_in_existing_gap_bytes':8,
            'private_ram_address_bound':False,'provider':'synthetic provider in this generic ABI fixture; selected actual boot/provider checked separately',
            'cold_boot_context_and_interrupt_delivery_verified':False,'hardware_activated':False}
