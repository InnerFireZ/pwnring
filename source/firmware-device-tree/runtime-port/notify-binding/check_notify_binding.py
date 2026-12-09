#!/usr/bin/env python3
"""Host guard tests and compiled-M0 provider tests; no native producer installed."""
from pathlib import Path
import ast, hashlib, io, json, re, shutil, subprocess, sys, tempfile
sys.dont_write_bytecode=True
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_MCLASS
from elftools.elf.elffile import ELFFile
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_MODE_MCLASS, UC_HOOK_CODE
from unicorn.arm_const import (UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_R2,UC_ARM_REG_R3,
    UC_ARM_REG_R4,UC_ARM_REG_R5,UC_ARM_REG_R6,UC_ARM_REG_R7,UC_ARM_REG_R8,UC_ARM_REG_R9,
    UC_ARM_REG_R10,UC_ARM_REG_R11,UC_ARM_REG_SP,UC_ARM_REG_LR,UC_ARM_REG_PC,UC_ARM_REG_PRIMASK)
HERE=Path(__file__).resolve().parent
RUNTIME=HERE.parent
ROOT=RUNTIME.parents[2]
META=RUNTIME.parent/'display-transport-port'
SDK=Path('/tmp/orbit-r11c-sdk-reference/vendor/realtek/BEE3_SDK_V1.4.1/sdk/inc/bluetooth/profile')
LLD=ROOT/'analysis/hid-project/tools/lld/usr/lib/llvm-21/bin/ld.lld'
PIN='2d0f480efde36a17bdd1896020fff2a4f2b3105da72077b1d0b9664a29aaf1c2'
REGS=[UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_R2,UC_ARM_REG_R3]
SAVED=[UC_ARM_REG_R4,UC_ARM_REG_R5,UC_ARM_REG_R6,UC_ARM_REG_R7,UC_ARM_REG_R8,UC_ARM_REG_R9,UC_ARM_REG_R10,UC_ARM_REG_R11]
BUILD=HERE/'build'
def run(args):
    p=subprocess.run(list(map(str,args)),capture_output=True,text=True,timeout=60)
    if p.returncode:raise RuntimeError(p.stdout+p.stderr)
    return p.stdout.strip()
def flags():
    tree=ast.parse((RUNTIME/'prepare.py').read_text())
    node=next(n.value for n in ast.walk(tree) if isinstance(n,ast.Assign)
              and any(isinstance(t,ast.Name) and t.id=='flags' for t in n.targets))
    values=dict(compiler=shutil.which('clang'),MODS=str(ROOT/'firmware/mods'),SDK=str(SDK))
    return [ast.literal_eval(n) if isinstance(n,ast.Constant) else values[n.id] for n in node.elts]
def audit(path):
    elf=ELFFile(io.BytesIO(path.read_bytes()));symbols=list(elf.get_section_by_name('.symtab').iter_symbols())
    attrs=run(['readelf','-A',path]);assert 'Tag_CPU_arch: v6S-M' in attrs and 'Tag_THUMB_ISA_use: Thumb-1' in attrs
    decoder=Cs(CS_ARCH_ARM,CS_MODE_THUMB|CS_MODE_MCLASS);count=0;flash=0
    for ix,section in enumerate(elf.iter_sections()):
        size=int(section['sh_size']);bits=int(section['sh_flags'])
        if bits&2 and section['sh_type']!='SHT_NOBITS':flash+=size
        if not bits&4 or not size:continue
        marks=sorted({(int(s['st_value'])&~1,s.name.split('.')[0]) for s in symbols
                      if s['st_shndx']==ix and re.match(r'^\$[td](?:\.|$)',s.name)})
        assert marks and marks[0]==(0,'$t')
        for k,(start,kind) in enumerate(marks):
            end=marks[k+1][0] if k+1<len(marks) else size
            if kind=='$d':continue
            ins=list(decoder.disasm(section.data()[start:end],start));assert sum(i.size for i in ins)==end-start
            for i in ins:
                assert i.size==2 or i.mnemonic=='bl' or i.mnemonic in ('mrs','msr'),(section.name,i.mnemonic,i.op_str)
                assert i.mnemonic not in ('cbz','cbnz') and not i.mnemonic.startswith('it')
            count+=len(ins)
    missing=sorted(s.name for s in symbols if s.name and s['st_shndx']=='SHN_UNDEF')
    return dict(flash_bytes=flash,instructions=count,undefined=missing,attributes=attrs)

def check_notify(run_tool,linker,objects,temp,root,definitions=()):
    """Reusable FINAL-object check; fixture-only native submit boundary recorded."""
    temp=Path(temp);root=Path(root);target=temp/'notify-provider-test.elf'
    script=temp/'notify-provider-test.ld'
    script.write_text('ENTRY(runtime_notify)\nSECTIONS { .text 0x880000 : { *(.text*) } .rodata : { *(.rodata*) } '
                      '.bss.pwn_event_queue 0x20e87c (NOLOAD) : { *(.bss.pwn_event_queue) } '
                      '/DISCARD/ : { *(.ARM.exidx*) *(.ARM.extab*) } }\n')
    roots=['runtime_notify','pwn_uart_notify_try','pwn_uart_notify_observe']
    command=[linker,'--gc-sections',*[f'--undefined={n}' for n in roots],*definitions,
             '-T',script,*objects,'-o',target]
    run_tool(command)
    elf=ELFFile(io.BytesIO(target.read_bytes()));symbols={s.name:int(s['st_value'])
        for s in elf.get_section_by_name('.symtab').iter_symbols() if s.name}
    assert set(roots)<=set(symbols)
    binary=(root/'firmware/original/R11C_1304/RT11C_1.00.17_251215.bin').read_bytes()
    assert hashlib.sha256(binary).hexdigest()==PIN
    results=[]
    def one(label,observe=False,changes=None,expect=0,expected_calls=0,accepted=1,args=None,flip=None,void_entry=False,bits=1):
        cpu=Uc(UC_ARCH_ARM,UC_MODE_THUMB|UC_MODE_MCLASS)
        cpu.mem_map(0x200000,0x20000);cpu.mem_map(0x820000,0x30000)
        cpu.mem_map(0x880000,0x10000);cpu.mem_map(0x900000,0x1000)
        cpu.mem_write(0x825fb0,binary)
        for section in elf.iter_sections():
            if int(section['sh_flags'])&2 and section['sh_type']!='SHT_NOBITS' and int(section['sh_size']):
                cpu.mem_write(int(section['sh_addr']),section.data())
        put=lambda a,v,n=4:cpu.mem_write(a,int(v).to_bytes(n,'little'))
        # events[16]*36 precede read/count/epoch: epoch is queue+584, not +8.
        put(0x826730,0x64ac);put(0x20e03c,0x50575231);put(0x20eac4,7)
        put(0x209bdd,2,1);put(0x209bde,0,1);put(0x209be7,3,1)
        cpu.mem_write(0x20ead4,bytes.fromhex('0700000000030100'))
        packet=bytes(range(1,17));cpu.mem_write(0x201000,packet)
        before_state=bytes(cpu.mem_read(0x20ead4,8))
        if changes:changes(cpu,put)
        entry_mask=cpu.reg_read(UC_ARM_REG_PRIMASK)
        source_before=bytes(cpu.mem_read(0x201000,16));calls=[];getters=0
        def hook(emu,address,size,unused):
            nonlocal getters
            if address==0x900000:emu.emu_stop();return
            if address==(symbols['runtime_current_epoch']&~1):
                getters+=1
                if flip=='epoch' and getters==2:put(0x20eac4,8)
                if flip=='conn' and getters==2:put(0x209bde,1,1)
            if address==0x83c0d2:
                assert emu.reg_read(UC_ARM_REG_PRIMASK)==0
                values=[emu.reg_read(r) for r in REGS]
                stack=emu.reg_read(UC_ARM_REG_SP)
                n=int.from_bytes(emu.mem_read(stack,4),'little');kind=int.from_bytes(emu.mem_read(stack+4,4),'little')
                assert values[:3]==[0,3,4] and n==16 and kind==1
                emu.mem_write(0x202000,bytes(emu.mem_read(values[3],16)))
                calls.append(dict(conn=values[0],service=values[1],index=values[2],length=n,type=kind))
                emu.reg_write(UC_ARM_REG_R0,accepted);emu.reg_write(UC_ARM_REG_PC,emu.reg_read(UC_ARM_REG_LR))
        cpu.hook_add(UC_HOOK_CODE,hook)
        sp=0x21f000;cpu.reg_write(UC_ARM_REG_SP,sp);cpu.reg_write(UC_ARM_REG_LR,0x900001)
        saved=[0x12340000+i for i in range(8)]
        for register,value in zip(SAVED,saved):cpu.reg_write(register,value)
        redzone=b'\xa5'*32;cpu.mem_write(sp-512,redzone)
        values=args or ([7,0,3,5] if observe else [0x201000,0,0,0])
        for register,value in zip(REGS,values):cpu.reg_write(register,value)
        if observe:put(sp,bits)
        entry='runtime_notify' if void_entry else 'pwn_uart_notify_observe' if observe else 'pwn_uart_notify_try'
        cpu.emu_start(symbols[entry],0x900000,count=10000)
        assert cpu.reg_read(UC_ARM_REG_PC)==0x900000,label
        if not void_entry:assert cpu.reg_read(UC_ARM_REG_R0)==expect,(label,cpu.reg_read(UC_ARM_REG_R0),expect)
        assert len(calls)==expected_calls,(label,calls)
        assert cpu.reg_read(UC_ARM_REG_SP)==sp and [cpu.reg_read(r) for r in SAVED]==saved
        assert cpu.reg_read(UC_ARM_REG_PRIMASK)==entry_mask
        assert bytes(cpu.mem_read(sp-512,32))==redzone
        assert bytes(cpu.mem_read(0x201000,16))==source_before
        if calls:
            assert bytes(cpu.mem_read(0x202000,16))==source_before
            cpu.mem_write(0x201000,b'\0'*16);assert bytes(cpu.mem_read(0x202000,16))==source_before
        if observe and not expect:assert bytes(cpu.mem_read(0x20ead4,8))==before_state
        if observe and expect:assert bytes(cpu.mem_read(0x20ead4,8))==bytes([7,0,0,0,0,3,int(bits==1),0])
        results.append(dict(case=label,return_value_checked=None if void_entry else expect,
                            recorded_native_send_calls=len(calls),saved_registers_stack_source_and_irq_mask_preserved=True))
    one('ready without keyboard allocation',expect=1,expected_calls=1)
    one('real void ABI submits once',void_entry=True,expected_calls=1)
    one('void ABI refuses disabled subscription',void_entry=True,changes=lambda c,p:p(0x20eada,0,1))
    one('native submission rejected',expected_calls=1,accepted=0)
    one('unexpected non1 result refused',expected_calls=1,accepted=2)
    one('ready cookie missing',changes=lambda c,p:p(0x20e03c,0))
    one('boot span not expanded',changes=lambda c,p:p(0x826730,0x5814))
    one('cold metadata disabled',changes=lambda c,p:p(0x20ead4,0,8))
    one('subscription disabled',changes=lambda c,p:p(0x20eada,0,1))
    one('subscription corrupted',changes=lambda c,p:p(0x20eada,2,1))
    one('reserved byte dirty',changes=lambda c,p:p(0x20eadb,1,1))
    one('metadata old epoch',changes=lambda c,p:p(0x20ead4,6))
    one('current epoch invalid',changes=lambda c,p:p(0x20eac4,0))
    one('live connection changed',changes=lambda c,p:p(0x209bde,1,1))
    one('live connection invalid',changes=lambda c,p:p(0x209bde,255,1))
    one('UART service changed',changes=lambda c,p:p(0x209be7,4,1))
    one('UART service invalid',changes=lambda c,p:p(0x209be7,255,1))
    one('link not ready',changes=lambda c,p:p(0x209bdd,1,1))
    one('entry IRQ masked',changes=lambda c,p:c.reg_write(UC_ARM_REG_PRIMASK,1))
    one('epoch changes after snapshot',flip='epoch')
    one('connection changes after snapshot',flip='conn')
    one('qualified supplied observation',observe=True,expect=1,changes=lambda c,p:p(0x20ead4,0,8))
    one('qualified disable observation',observe=True,expect=1,bits=0)
    one('late supplied observation preserves newer',observe=True,args=[6,0,3,5])
    one('wrong connection observation preserves state',observe=True,args=[7,1,3,5])
    one('wrong characteristic observation preserves state',observe=True,args=[7,0,3,4])
    return dict(actual_compiled_m0_cases=results,send_boundary='native83c0d2 substituted: six arguments/copy/acceptance recorded',
                native_subscription_producer_installed=False,remote_delivery_proven=False,hardware_tested=False,flash_ready=False)

def main():
    BUILD.mkdir(exist_ok=True);compiler=shutil.which('clang');common=flags()
    includes=[x for p in (RUNTIME,ROOT/'firmware/mods',RUNTIME.parent/'no-display-security',SDK) for x in ('-I',str(p))]
    select=['-DPWNRING_SELECT_STOCK17_GATT_ABI'];host=[compiler,'-std=c11','-Wall','-Wextra','-Werror','-g','-O1','-fsanitize=address,undefined',*select,*includes]
    host_meta=BUILD/'host-metadata.o'
    run([*host,'-Dpwn_uart_notify_state_port=pwn_reserved_uart_notify_state_port','-c',META/'uart_notify_state.c','-o',host_meta])
    run([*host,HERE/'notify_binding.c',HERE/'notify_binding_test.c',host_meta,'-o',BUILD/'host-test'])
    host_result=run([BUILD/'host-test']);print(host_result)
    specs=[(HERE/'notify_binding.c',select),(HERE/'stock17_notify_backend.c',select),(META/'uart_notify_state.c',select),
           (RUNTIME/'stock17_gatt.c',select),(RUNTIME/'stock17_boot.c',['-DPWNRING_SELECT_STOCK17_BOOT_ABI']),
           (RUNTIME/'stock17_link.c',['-DPWNRING_SELECT_STOCK17_LINK_ABI']),(RUNTIME/'irq_m0.c',[]),
           (RUNTIME/'event_queue.c',[]),(RUNTIME/'runtime_bridge.c',[])]
    objects=[];commands=[]
    for i,(source,extra) in enumerate(specs):
        obj=BUILD/f'{i:02d}-{source.stem}.o';command=[*common,*includes,*extra,'-c',source,'-o',obj]
        run(command);commands.append(list(map(str,command)));objects.append(obj)
    audits={p.name:audit(p) for p in objects[:3]}
    component=BUILD/'notify-source-component.o'
    command=[LLD,'-r','--gc-sections','--undefined=runtime_notify','--undefined=pwn_uart_notify_observe',
             '-T',RUNTIME/'component.ld',*objects[:3],'-o',component]
    run(command);component_audit=audit(component)
    with tempfile.TemporaryDirectory(prefix='pwnring-notify-fixture-',dir='/tmp') as fixture:
        proof=check_notify(run,LLD,objects,Path(fixture),ROOT)
    tracked=[HERE/'notify_binding.c',HERE/'notify_binding.h',HERE/'stock17_notify_backend.c',HERE/'notify_binding_test.c',Path(__file__),
             META/'uart_notify_state.c',META/'uart_notify_state.h',RUNTIME/'GATT-SEND.md',RUNTIME.parent/'notify-query-review/REVIEW.md']
    report=dict(host_sanitizers=host_result,compiled_sources={str(p):hashlib.sha256(p.read_bytes()).hexdigest() for p,_ in specs},
                evidence_inputs={str(p):hashlib.sha256(p.read_bytes()).hexdigest() for p in tracked},
                compile_flags=common,source_object_audits=audits,source_component=component_audit,
                source_component_sha256=hashlib.sha256(component.read_bytes()).hexdigest(),
                m0=proof,selected_in_production=False,
                new_private_ram_bytes=0,reserved_uart_bytes=8,activation_complete=False,flash_ready=False)
    (HERE/'commands.json').write_text(json.dumps(commands,indent=2)+'\n')
    (HERE/'notify-binding-checks.json').write_text(json.dumps(report,indent=2)+'\n')
    print(f'PASS:{len(proof["actual_compiled_m0_cases"])} compiled-M0 cases;no producer installation or delivery claim.')
if __name__=='__main__':main()
