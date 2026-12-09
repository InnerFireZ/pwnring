"""Selected stock17 ABI bindings, executed only in an offline Unicorn fixture."""
import hashlib,io,struct,sys
from pathlib import Path
from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB,CS_MODE_MCLASS
from elftools.elf.elffile import ELFFile
from unicorn import UC_HOOK_CODE
from unicorn.arm_const import UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_R2,UC_ARM_REG_R3,UC_ARM_REG_R4,UC_ARM_REG_R5,UC_ARM_REG_R6,UC_ARM_REG_R7,UC_ARM_REG_R8,UC_ARM_REG_R9,UC_ARM_REG_R10,UC_ARM_REG_R11,UC_ARM_REG_SP,UC_ARM_REG_LR,UC_ARM_REG_PC
PINNED='2d0f480efde36a17bdd1896020fff2a4f2b3105da72077b1d0b9664a29aaf1c2'
TARGETS={'runtime_display':0x83af72,'runtime_stock_single':0x83b1a8,'runtime_stock_hold':0x838aca,'runtime_stock_gap':0x82ced8}
REGS=[UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_R2,UC_ARM_REG_R3]
SAVED=[UC_ARM_REG_R4,UC_ARM_REG_R5,UC_ARM_REG_R6,UC_ARM_REG_R7,UC_ARM_REG_R8,UC_ARM_REG_R9,UC_ARM_REG_R10,UC_ARM_REG_R11]

def check_stock17(run,linker,obj,temp,root,definitions=()):
    # Import existing read-only helpers without invoking their report-writing main.
    sys.path.insert(0,str(root/'analysis/r11c-1304-stock/platform-port'))
    import check_stock_ports as stock
    raw=stock.ORIGINAL.read_bytes();assert hashlib.sha256(raw).hexdigest()==PINNED;stock.validate(raw)
    ram,overlay,_=stock.initialize(raw)
    image=temp/'stock17-abi-test.elf';run([linker,'-Ttext=0x850000','--entry=runtime_display',*definitions,obj,'-o',image])
    elf=ELFFile(io.BytesIO(image.read_bytes()));symbols={s.name:int(s['st_value']) for s in elf.get_section_by_name('.symtab').iter_symbols()}
    code=[(int(s['sh_addr']),s.data()) for s in elf.iter_sections() if int(s['sh_flags'])&2 and s['sh_type']!='SHT_NOBITS' and int(s['sh_size'])]
    results=[];md=Cs(CS_ARCH_ARM,CS_MODE_THUMB|CS_MODE_MCLASS)
    def setup():
        cpu=stock.setup(raw,ram,overlay);cpu.mem_map(0x850000,0x30000)
        for address,data in code:cpu.mem_write(address,data)
        for i,reg in enumerate(SAVED):cpu.reg_write(reg,0xa5000000+i)
        return cpu
    def returned(cpu,value=None):
        if value is not None:cpu.reg_write(UC_ARM_REG_R0,value)
        cpu.reg_write(UC_ARM_REG_PC,cpu.reg_read(UC_ARM_REG_LR))
    def call(cpu,address,*args):
        for reg,value in zip(REGS,args):cpu.reg_write(reg,value)
        cpu.reg_write(UC_ARM_REG_SP,0x203000);cpu.reg_write(UC_ARM_REG_LR,0x1001)
        # Stack may change inside its own frame; lower guard and final SP must survive.
        cpu.mem_write(0x202d00,b'\x5a'*32)
        cpu.emu_start(address|1,0x1000,count=15000)
        assert cpu.reg_read(UC_ARM_REG_PC)==0x1000 and cpu.reg_read(UC_ARM_REG_SP)==0x203000
        assert bytes(cpu.mem_read(0x202d00,32))==b'\x5a'*32
        assert all(cpu.reg_read(reg)==0xa5000000+i for i,reg in enumerate(SAVED))
    def bl(site,target):
        delta=(target&~1)-(site+4);assert delta%2==0 and -(1<<22)<=delta<(1<<22)
        encoded=struct.pack('<HH',0xf000|((delta>>12)&0x7ff),0xf800|((delta>>1)&0x7ff))
        decoded=list(md.disasm(encoded,site));assert len(decoded)==1 and decoded[0].mnemonic=='bl' and int(decoded[0].op_str[1:],16)==(target&~1)
        return encoded
    def unchanged_targets(cpu):
        for address in TARGETS.values():assert bytes(cpu.mem_read(address,16))==raw[address-0x825fb0:address-0x825fb0+16]
    # Twelve original wire/orientation cases, now through the actual compiled binding.
    for rotated in (0,1):
      for running in (0,1):
       for color in (0,1,2):
        cpu=setup();frame=bytearray([3,color,0,6,0x4f,0x4f,7,0x32,3,21,0,0,0,0,0,0])
        if not running:frame[2:7]=bytes(5)
        cpu.mem_write(0x202000,bytes(frame));cpu.mem_write(0x20dbc5,bytes([rotated]));before=bytes(cpu.mem_read(0x201ffc,24));wire=[];entered=[]
        def hook(emu,address,size,ignored):
            a,b,c=[emu.reg_read(reg) for reg in REGS[:3]]
            if address==0x83af72:entered.append([a,b])
            elif address==0x3f918:assert b==20;emu.mem_write(a,bytes(b));returned(emu)
            elif address==0x3f848:assert b==0x202000 and c==16;emu.mem_write(a,bytes(emu.mem_read(b,c)));returned(emu)
            elif address==0x83b6c2:assert a==0x32;returned(emu)
            elif address==0x83b39c:assert a==0x40012000 and c==18;wire.append(bytes(emu.mem_read(b,c)));returned(emu)
            elif address<0x40000 and address!=0x1000:raise AssertionError('Unmodeled ROM '+hex(address))
        cpu.hook_add(UC_HOOK_CODE,hook);call(cpu,symbols['runtime_display'],0x202000,16)
        expected=bytearray(b'\x55\xaa'+frame)
        if rotated:expected[4:9]=bytes(((v&7)<<3)|((v&0x38)>>3)|(v&0x40) for v in reversed(frame[2:7]))
        assert entered==[[0x202000,16]] and wire==[bytes(expected)] and bytes(cpu.mem_read(0x201ffc,24))==before
        unchanged_targets(cpu);results.append({'kind':'display','rotated':rotated,'running':running,'color':color,'passed':True})
    for pointer,length in [(0,16),(0x60000000,0),(0x60000000,15),(0x60000000,17)]:
        cpu=setup()
        def hook(emu,address,size,ignored):assert address!=0x83af72,'Invalid frame reached stock'
        cpu.hook_add(UC_HOOK_CODE,hook);call(cpu,symbols['runtime_display'],pointer,length);results.append({'kind':'invalid_display','passed':True})
    # Execute actual single prologue/early return; emulate only its external busy query.
    for cause in (0xf,0x11,0xff):
        cpu=setup();seen=[]
        def hook(emu,address,size,ignored):
            if address==0x83b1a8:seen.append(emu.reg_read(UC_ARM_REG_R0))
            elif address==0x828cce:returned(emu,1)
            elif address<0x40000 and address!=0x1000:raise AssertionError(hex(address))
        cpu.hook_add(UC_HOOK_CODE,hook);call(cpu,symbols['runtime_stock_single'],cause);assert seen==[cause];unchanged_targets(cpu)
        results.append({'kind':'single_actual_early_return','cause':cause,'passed':True})
    # Actual hold function stores the low16-bit signed arguments. Its redraw is modeled.
    record=struct.unpack_from('<I',raw,0x838b3c-0x825fb0)[0]
    assert 0x207c00<=record<0x20df68
    for cause,first,second,prior in [(0x12,-123,456,0),(0x13,-32768,32767,1),(0x12,0,0,0x12)]:
        cpu=setup();cpu.mem_write(record-4,b'\x5a'*20);cpu.mem_write(record,bytes([prior,0,0,0,0,0]));before=bytes(cpu.mem_read(record-4,20));seen=[]
        def hook(emu,address,size,ignored):
            if address==0x838aca:seen.append([emu.reg_read(reg) for reg in REGS[:3]])
            elif address==0x3f848:
                a,b,c=[emu.reg_read(reg) for reg in REGS[:3]];assert a==record+6 and b==record and c==6;emu.mem_write(a,bytes(emu.mem_read(b,c)));returned(emu)
            elif address==0x827128:returned(emu)
            elif address<0x40000 and address!=0x1000:raise AssertionError(hex(address))
        cpu.hook_add(UC_HOOK_CODE,hook);call(cpu,symbols['runtime_stock_hold'],cause,first&0xffffffff,second&0xffffffff)
        assert seen==[[cause,first&0xffffffff,second&0xffffffff]]
        after=bytes(cpu.mem_read(record-4,20));assert after[:4]==before[:4] and after[16:]==before[16:]
        assert bytes(cpu.mem_read(record,6))==bytes([cause,0])+struct.pack('<hh',first,second);unchanged_targets(cpu)
        results.append({'kind':'hold_actual_stores','cause':cause,'first':first,'second':second,'passed':True})
    # In-memory fixture patches ONLY two physical BL sites, never shared functions.
    button_cases=[('short_next',0,1,0,0,'runtime_stock_single',0x11),('short_wake',0,1,0,1,'runtime_stock_single',0xf),
      ('hold_first',1,1,6,0,'runtime_stock_hold',0x12),('hold_later',1,1,18,0,'runtime_stock_hold',0x13),
      ('hold_between',1,1,7,0,None,None),('release_other',0,5,0,0,None,0x11),('release_after_hold',0,1,6,0,None,None)]
    for name,down,subtype,count,screen,expected_wrapper,cause in button_cases:
        cpu=setup();cpu.mem_write(0x208594,bytes([down,subtype,count]));cpu.mem_write(0x83b4f8,bl(0x83b4f8,symbols['runtime_stock_single']));cpu.mem_write(0x83b4dc,bl(0x83b4dc,symbols['runtime_stock_hold']));wrappers=[];targets=[];timer=[]
        def hook(emu,address,size,ignored):
            for label in ['runtime_stock_single','runtime_stock_hold']:
                if address==(symbols[label]&~1):wrappers.append(label)
            if address==0x83b478:returned(emu,screen)
            elif address==0x829c90:
                args=[emu.reg_read(reg) for reg in REGS];assert args[1:]==[0x83b49b,250,0];timer.append(1);returned(emu)
            elif address in (0x83b1a8,0x838aca):targets.append([emu.reg_read(reg) for reg in REGS[:3]]);returned(emu)
            elif address<0x40000 and address!=0x1000:raise AssertionError(hex(address))
        cpu.hook_add(UC_HOOK_CODE,hook);call(cpu,0x83b49a)
        assert wrappers==([] if expected_wrapper is None else [expected_wrapper]);assert len(targets)==int(cause is not None) and len(timer)==down
        if cause is not None:
            assert targets[0][0]==cause
            if expected_wrapper!='runtime_stock_single':assert targets[0][1:]==[0,0]
        if not down:assert bytes(cpu.mem_read(0x208594,3))==bytes(3)
        unchanged_targets(cpu);results.append({'kind':'physical_sites_only','case':name,'passed':True})
    # Native APP type0 handoff is patched at its BL site, not its shared GAP target.
    routes={0x82cdc0,0x82cc4e,0x82cbea,0x82cb66,0x82cab2,0x83c6a8,0x83c660,0x83c6be,0x83c676,0x83c414}
    reference=stock.gap_checks(raw,ram,overlay)
    for subtype in range(13):
        cpu=setup();message=struct.pack('<HHI',0,subtype,0x06050403);seen=[];entries=[];wrapper=[];entry_stack=[];sources=[]
        cpu.mem_write(0x82cff4,bl(0x82cff4,symbols['runtime_stock_gap']))
        def hook(emu,address,size,ignored):
            if address==(symbols['runtime_stock_gap']&~1):
                wrapper.append(1);sources.append(emu.reg_read(UC_ARM_REG_R0));assert bytes(emu.mem_read(sources[-1],8))==message
            elif address==0x82ced8:entries.append(1);entry_stack.append(emu.reg_read(UC_ARM_REG_SP))
            elif address==0x5aa8:returned(emu)
            elif address in routes:
                args=[emu.reg_read(reg) for reg in REGS[:3]]
                # Compare stack output pointers by their offset in the GAP frame,
                # not an absolute address that changes with the wrapper's frame.
                args=[v+(0x203000-entry_stack[0]) if 0x202d00<=v<0x203000 else v for v in args]
                seen.append({'target':hex(address),'arguments':args});returned(emu)
            elif address<0x40000 and address!=0x1000:raise AssertionError(hex(address))
        cpu.hook_add(UC_HOOK_CODE,hook);call(cpu,0x82cfd6,*struct.unpack('<II',message))
        blocked=6<=subtype<=10
        assert wrapper==[1] and entries==([] if blocked else [1]) and seen==([] if blocked else reference[subtype]['calls']),(subtype,wrapper,entries,seen,reference[subtype]['calls'])
        assert len(sources)==1 and bytes(cpu.mem_read(sources[0],8))==message
        unchanged_targets(cpu);results.append({'kind':'app_io_gap_chain','subtype':subtype,'security_fallback_blocked':blocked,'passed':True})
    # Real runtime_event.data begins at offset19, so caller storage need not align.
    cpu=setup();message=struct.pack('<HHI',0,2,0x06050403);cpu.mem_write(0x201ffd,b'\x5a'*16);cpu.mem_write(0x202001,message);before=bytes(cpu.mem_read(0x201ffd,16));entered=[]
    def hook(emu,address,size,ignored):
        if address==0x82ced8:
            pointer=emu.reg_read(UC_ARM_REG_R0);assert pointer%4==0 and bytes(emu.mem_read(pointer,8))==message;entered.append(pointer)
        elif address==0x5aa8:returned(emu)
        elif address in routes:returned(emu)
        elif address<0x40000 and address!=0x1000:raise AssertionError(hex(address))
    cpu.hook_add(UC_HOOK_CODE,hook);call(cpu,symbols['runtime_stock_gap'],0x202001)
    assert len(entered)==1 and bytes(cpu.mem_read(0x201ffd,16))==before;results.append({'kind':'unaligned_event_data_copied_to_aligned_gap_input','passed':True})
    for pointer,message in [(0,None),(0x202000,bytes([14,0,1,0,0,0,0,0]))]:
        cpu=setup()
        if message:cpu.mem_write(pointer,message)
        def hook(emu,address,size,ignored):assert address!=0x82ced8
        cpu.hook_add(UC_HOOK_CODE,hook);call(cpu,symbols['runtime_stock_gap'],pointer);results.append({'kind':'invalid_gap','passed':True})
    assert len(results)==45 and all(case['passed'] for case in results)
    assert hashlib.sha256(stock.ORIGINAL.read_bytes()).hexdigest()==PINNED
    return {'original_sha256':PINNED,'cases':results,'passed':True,'source_addresses':{k:hex(v) for k,v in TARGETS.items()},
        'selected_binding_count':4,'stock_shared_functions_unmodified':True,'actual_native_paths':'display emitter/transform, single early return, hold stores, physical poll, APP IO/GAP switch',
        'substitutions':['ROM clear/copy/logger','display peripheral submission/mode','single busy-query returns1','hold redraw','button downstream actions/timer','GAP downstream actions'],
        'physical_hook_ownership':'Only in-memory fixture BL83b4f8/83b4dc;83b506 release remains stock; no patch artifact emitted',
        'task_context_and_producer_order_verified':False,'physical_display_charge_recovery_verified':False,'hardware_activated':False,'firmware_image_created':False}
