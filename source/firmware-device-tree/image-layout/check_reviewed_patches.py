#!/usr/bin/env python3
"""Verify exact stock hooks and BL encoding without writing a firmware image."""
from pathlib import Path
import hashlib,json,shutil,subprocess,tempfile
import link_current
from check_link_current import ASSEMBLY
from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB,CS_MODE_MCLASS
import reviewed_patches as patches

def main():
    md=Cs(CS_ARCH_ARM,CS_MODE_THUMB|CS_MODE_MCLASS)
    symbols={name:0x847201+8*i for i,name in enumerate(dict.fromkeys(name for _,_,name in patches.CALLS))}
    result=patches.plan(symbols);assert len(result)==len(patches.CALLS)+len(patches.FIXED_PATCHES)
    retirement=next(item for item in result if item['address']=='0x83a964')
    assert retirement['expected']=='3eb51549' and retirement['replacement']=='ff207047'
    assert [(i.mnemonic,i.op_str) for i in md.disasm(bytes.fromhex(retirement['replacement']),0x83a964)]==[('movs','r0, #0xff'),('bx','lr')]
    default=next(item for item in result if item['address']=='0x83b2a6')
    assert default['expected']=='0321' and default['replacement']=='0121'
    assert [(i.mnemonic,i.op_str) for i in md.disasm(bytes.fromhex(default['replacement']),0x83b2a6)]==[('movs','r1, #1')]
    service=next(item for item in result if item['purpose']=='pwn_stock17_services_initialize')
    assert service['address']=='0x8269ac' and service['package_offset']=='0x9fc' and service['expected']=='06f022ff'
    native_service=list(md.disasm(bytes.fromhex(service['expected']),0x8269ac))
    assert len(native_service)==1 and native_service[0].mnemonic=='bl' and native_service[0].op_str=='#0x82d7f4'
    for item in result[:len(patches.CALLS)]:
        address=int(item['address'],16)
        decoded=list(md.disasm(bytes.fromhex(item['replacement']),address))
        assert len(decoded)==1 and decoded[0].mnemonic=='bl'
        assert int(decoded[0].op_str.lstrip('#'),16)==symbols[item['purpose']]&~1
        native=list(md.disasm(bytes.fromhex(item['expected']),address))
        if address==0x83b472:
            assert [(x.mnemonic,x.op_str) for x in native]==[('movs','r0, #0'),('strb','r0, [r1, #8]')]
        elif address==0x83b224:
            assert [(x.mnemonic,x.op_str) for x in native]==[('adds','r0, r0, #1'),('uxtb','r0, r0')]
        elif address==0x83b24e:
            assert [(x.mnemonic,x.op_str) for x in native]==[('ldrb','r0, [r5, #5]'),('cmp','r0, #0')]
        else:
            assert len(native)==1 and native[0].mnemonic=='bl'
            if address==0x82b400:assert native[0].op_str=='#0x828cce'
    release=bytearray(bytes.fromhex('9949002008727047'))
    for item in result:
        address=int(item['address'],16)
        if 0x83b470<=address<0x83b478:
            value=bytes.fromhex(item['replacement']);release[address-0x83b470:address-0x83b470+len(value)]=value
    release_code=list(md.disasm(bytes(release),0x83b470))
    assert [i.mnemonic for i in release_code]==['push','bl','pop']
    assert release_code[0].op_str=='{r3, lr}' and release_code[2].op_str=='{r3, pc}'
    assert int(release_code[1].op_str.lstrip('#'),16)==symbols['pwn_stock17_button_release']&~1
    cases=0
    for pc in (0x2826708,0x282d626):
        for offset in (-0x1000000,-0x400000,-4096,-2,0,2,4094,0x3ffffe,0xfffffe):
            target=pc+4+offset;code=patches.thumb_bl(pc,target)
            decoded=list(md.disasm(code,pc));assert len(decoded)==1 and decoded[0].mnemonic=='bl' and int(decoded[0].op_str.lstrip('#'),16)==target
            cases+=1
    rejects=[]
    for name,changed in [('missing',{}),('even',{**symbols,'pwn_stock17_name_get':0x847210}),('out_of_flash',{**symbols,'pwn_stock17_name_get':0x84a001})]:
        try:patches.plan(changed)
        except ValueError:rejects.append(name)
        else:raise AssertionError('Accepted '+name)
    for name,pc,target in [('odd_pc',1,4),('odd_target',0,5),('too_far_positive',0,0x1000004),('too_far_negative',0x1000006,0)]:
        try:patches.thumb_bl(pc,target)
        except ValueError:rejects.append(name)
        else:raise AssertionError('Accepted '+name)
    with tempfile.TemporaryDirectory(prefix='r11c-patch-plan-',dir='/tmp') as directory:
        work=Path(directory)
        wrappers=sorted({name for _,_,name in patches.CALLS}-{'pwn_stock17_ram_initialize'})
        extra='\n.section .text,"ax",%progbits\n'
        for name in wrappers:
            extra+=f'.global {name}\n.type {name},%function\n.thumb_func\n{name}:\n bx lr\n.size {name},.-{name}\n'
        middle=extra.replace('.global pwn_stock17_name_get\n.type pwn_stock17_name_get,%function\n.thumb_func\npwn_stock17_name_get:\n bx lr\n.size pwn_stock17_name_get,.-pwn_stock17_name_get', '.thumb_func\nname_base:\n bl name_base\n.global pwn_stock17_name_get\n.type pwn_stock17_name_get,%function\n.thumb_set pwn_stock17_name_get,name_base+2\n.size pwn_stock17_name_get,2')
        for kind,source in [('valid',ASSEMBLY+extra),('middle_instruction',ASSEMBLY+middle),('missing_hooks',ASSEMBLY),('missing_service_hook',ASSEMBLY+extra.replace('.global pwn_stock17_services_initialize\n.type pwn_stock17_services_initialize,%function\n.thumb_func\npwn_stock17_services_initialize:\n bx lr\n.size pwn_stock17_services_initialize,.-pwn_stock17_services_initialize\n','')),('literal_target',ASSEMBLY+extra.replace('pwn_stock17_name_get:\n bx lr','pwn_stock17_name_get:\n .word 0x47704770')),('not_function',ASSEMBLY+extra.replace('.type pwn_stock17_name_get,%function\n.thumb_func','.type pwn_stock17_name_get,%object'))]:
            assembly=work/(kind+'.s');obj=work/(kind+'.o');elf=work/(kind+'.elf')
            assembly.write_text(source)
            subprocess.run([shutil.which('clang'),'--target=arm-none-eabi','-mcpu=cortex-m0plus','-mthumb','-c',str(assembly),'-o',str(obj)],check=True,capture_output=True,timeout=30)
            link_current.link(obj,elf)
            try:report=patches.from_elf(elf)
            except ValueError:
                assert kind!='valid';rejects.append(kind)
            else:
                assert kind=='valid' and len(report['reviewed_patches'])==len(patches.CALLS)+len(patches.FIXED_PATCHES) and not report['flash_ready']
    assert hashlib.sha256(patches.metadata.STOCK.read_bytes()).hexdigest()==patches.metadata.PIN
    report={'native_patch_sites_verified':len(result),'decoded_replacement_calls':len(patches.CALLS),'bl_boundary_cases':cases,'rejected_cases':rejects,'stock_sha256':patches.metadata.PIN,'complete_activation_manifest':False,'firmware_package_created':False,'flash_ready':False}
    (Path(__file__).parent/'reviewed-patch-checks.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report,indent=2))

if __name__=='__main__':main()
