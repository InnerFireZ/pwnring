#!/usr/bin/env python3
"""Temporary serializer fixtures; no complete production candidate or approval."""
from pathlib import Path
import hashlib,io,json,shutil,struct,subprocess,tempfile
from elftools.elf.elffile import ELFFile
import assemble_current as assembly
import link_current,reviewed_patches,metadata
from check_link_current import ASSEMBLY

HERE=Path(__file__).resolve().parent

def main():
    before=metadata.STOCK.read_bytes();rejected=[];valid=[]
    wrappers=sorted({name for _,_,name in reviewed_patches.CALLS}-{'pwn_stock17_ram_initialize'})
    extra='\n.section .text,"ax",%progbits\n'
    for name in wrappers:
        extra+=f'.global {name}\n.type {name},%function\n.thumb_func\n{name}:\n bx lr\n.size {name},.-{name}\n'
    with tempfile.TemporaryDirectory(prefix='r11c-assembly-',dir='/tmp') as directory:
        work=Path(directory);java=work/'AssemblyCheck.java'
        java.write_text('''import java.nio.file.*;import com.bako.ringlab.FirmwareImage;
public class AssemblyCheck {public static void main(String[]args)throws Exception {
 for(String path:args){FirmwareImage f=FirmwareImage.parse(Files.readAllBytes(Paths.get(path)));
  if(!f.hardware.equals("RT11C_V1.0")||!f.version.equals("RT11C_1.04.01_251215")||!f.applicationCrcPresent||f.isApprovedFor("RT11C_V1.0","RT11C_1.00.12_250610"))throw new AssertionError();
 }
}}''')
        subprocess.run(['javac','--release','8','-d',str(work),str(java),str(metadata.ROOT/'android/src/com/bako/ringlab/FirmwareImage.java')],check=True,capture_output=True,timeout=30)
        paths=[]
        for name,padding in [('minimal',0),('large_padding',4096),('maximum',None),('odd_padding',1)]:
            if padding is None:padding=0x24050-valid[0]['bytes']
            source=work/(name+'.s');obj=work/(name+'.o');elf=work/(name+'.elf')
            source.write_text(ASSEMBLY+extra+f'\n.section .rodata,"a",%progbits\n.space {padding},0x5a\n')
            subprocess.run([shutil.which('clang'),'--target=arm-none-eabi','-mcpu=cortex-m0plus','-mthumb','-c',str(source),'-o',str(obj)],check=True,capture_output=True,timeout=30)
            link_current.link(obj,elf);data=elf.read_bytes();image,report=assembly.assemble(data)
            assert assembly.verify(image,data)==report and not report['install_approved'] and not report['complete_activation_manifest']
            assert report['native_patch_sites']==len(reviewed_patches.CALLS)+len(reviewed_patches.FIXED_PATCHES)==23
            assert len(image)%4==0 and struct.unpack_from('<III',image,4)==(len(image)-80,len(image)-80,sum(image[80:])&0xffffffff)
            assert metadata.crc16(image[0x450:])==struct.unpack_from('<H',image,0x56)[0]
            for offset in (0x52,0xb0):assert image[offset:offset+2]==before[offset:offset+2]
            elf_model=ELFFile(io.BytesIO(data));occupied=set()
            for section in elf_model.iter_sections():
                if not section['sh_flags']&2 or not section['sh_size'] or section['sh_addr']<0x8471cc:continue
                offset=int(section['sh_addr'])-assembly.LOAD+80;content=section.data()
                assert image[offset:offset+len(content)]==content
                occupied.update(range(offset,offset+len(content)))
            assert all(image[i]==255 for i in range(len(before),len(image)) if i not in occupied)
            if name=='maximum':assert len(image)==0x24050
            if name=='odd_padding':
                tail=image[max(occupied)+1:]
                assert 0<len(tail)<4 and tail==b'\xff'*len(tail)
            for patch in reviewed_patches.from_bytes(data)['reviewed_patches']:
                offset=int(patch['package_offset'],16);b=bytes.fromhex(patch['replacement']);assert image[offset:offset+len(b)]==b
            for case,offset in [('header',0x30),('unreviewed_stock',0x1000),('hook',0x826708-assembly.LOAD+80),('append',len(before)),('checksum',12)]:
                bad=bytearray(image);bad[offset]^=1
                try:assembly.verify(bad,data)
                except ValueError:rejected.append(name+':'+case)
                else:raise AssertionError('Accepted corruption '+case)
            for case,bad in [('truncated',image[:-4]),('extended',image+b'\0\0\0\0')]:
                try:assembly.verify(bad,data)
                except ValueError:rejected.append(name+':'+case)
                else:raise AssertionError('Accepted '+case)
            resealed=bytearray(image);resealed[0x1000]^=1
            struct.pack_into('<H',resealed,0x56,metadata.crc16(resealed[0x450:]))
            struct.pack_into('<I',resealed,12,sum(resealed[80:])&0xffffffff)
            try:assembly.verify(resealed,data)
            except ValueError:rejected.append(name+':rechecksummed_stock_change')
            else:raise AssertionError('Accepted unsupported but correctly checksummed modification')
            resealed_path=work/(name+'-resealed.bin');resealed_path.write_bytes(resealed);paths.append(str(resealed_path))
            fixture=work/(name+'.bin');fixture.write_bytes(image);paths.append(str(fixture));valid.append({'fixture':name,'bytes':len(image),'java_parse':True,'approved':False})
        subprocess.run(['java','-cp',str(work),'AssemblyCheck',*paths],check=True,capture_output=True,timeout=30)
        production=HERE.parent/'runtime-port/build/r11c-runtime-production-prep-m0.o'
        try:assembly.assemble(production.read_bytes())
        except ValueError as error:assert 'ET_EXEC' in str(error);rejected.append('production_ET_REL')
        else:raise AssertionError('Accepted incomplete production object')
    assert metadata.STOCK.read_bytes()==before
    report={'native_patch_sites_per_fixture':len(reviewed_patches.CALLS)+len(reviewed_patches.FIXED_PATCHES),'valid_temporary_fixtures':valid,'rejected_cases':rejected,'original_sha256':hashlib.sha256(before).hexdigest(),'temporary_fixtures_removed':True,'production_candidate_created':False,'install_approved':False,'flash_ready':False}
    (HERE/'assembly-checks.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report,indent=2))

if __name__=='__main__':main()
