#!/usr/bin/env python3
"""Check current-ring metadata and independently parse temporary fixtures in Java."""
from pathlib import Path
import hashlib,json,struct,subprocess,tempfile
import metadata

HERE=Path(__file__).resolve().parent
ROOT=metadata.ROOT

def main():
    original=metadata.STOCK.read_bytes();assert hashlib.sha256(original).hexdigest()==metadata.PIN
    assert metadata.crc16(b'123456789')==0xbb3d
    allowed=set(range(4,16))|set(range(0x56,0x5c))|{i for at in metadata.VERSION_OFFSETS for i in range(at,at+7)}
    results=[]
    with tempfile.TemporaryDirectory(prefix='r11c-metadata-',dir='/tmp') as directory:
        d=Path(directory);test=d/'MetadataCheck.java'
        test.write_text('''import java.nio.file.*;import com.bako.ringlab.FirmwareImage;
public class MetadataCheck {public static void main(String[]args)throws Exception {
 for(String path:args){FirmwareImage f=FirmwareImage.parse(Files.readAllBytes(Paths.get(path)));
  if(!f.hardware.equals("RT11C_V1.0")||!f.version.equals("RT11C_1.04.01_251215")||!f.applicationCrcPresent)
   throw new AssertionError("Metadata identity/CRC mismatch");
  if(f.isApprovedFor("RT11C_V1.0","RT11C_1.00.12_250610"))throw new AssertionError("Fixture unexpectedly approved");
 }
}}''')
        subprocess.run(['javac','--release','8','-d',str(d),str(test),str(ROOT/'android/src/com/bako/ringlab/FirmwareImage.java')],check=True,timeout=30)
        paths=[]
        for length in (len(original),len(original)+4,0x24050):
            image=original+bytes([0xff])*(length-len(original));result=metadata.finalize(image)
            assert len(result)==length
            assert all(a==b or i in allowed for i,(a,b) in enumerate(zip(image,result)))
            assert result[0x30:0x50]==original[0x30:0x50]
            assert struct.unpack_from('<III',result,4)==(length-80,length-80,sum(result[80:])&0xffffffff)
            assert struct.unpack_from('<I',result,0x58)[0]==length-0x450
            assert struct.unpack_from('<H',result,0x56)[0]==metadata.crc16(result[0x450:])
            p=d/('metadata-fixture-%d.bin'%length);p.write_bytes(result);paths.append(p)
            results.append({'package_bytes':length,'metadata_only_diff_verified':True,'java_parser_verified':True})
        subprocess.run(['java','-cp',str(d),'MetadataCheck',*map(str,paths)],check=True,timeout=30)
    rejects=[]
    bad_header=bytearray(original);bad_header[0x30]^=1
    bad_version=bytearray(original);bad_version[0x7af0]^=1
    for name,image in [('truncated',original[:-4]),('unaligned',original+b'\0'),('oversized',original+bytes(0x24054-len(original))),('wrong_hardware',bad_header),('changed_version',bad_version)]:
        try:metadata.finalize(image)
        except ValueError:rejects.append(name)
        else:raise AssertionError('Accepted '+name)
    assert hashlib.sha256(metadata.STOCK.read_bytes()).hexdigest()==metadata.PIN
    report={'stock_sha256':metadata.PIN,'source_sha256':{p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in [Path(__file__),HERE/'metadata.py']},
            'version_offsets_from_exact_stock17':[hex(at) for at in metadata.VERSION_OFFSETS],
            'target_version':'RT11C_1.04.01_251215','preserved_control_word':'0x0981','preserved_opaque_header_word_b0':'0x1041',
            'valid_fixture_cases':results,'rejected_cases':rejects,'full_linked_runtime_present':False,
            'boot_flag_semantics_qualified':False,'temporary_fixtures_removed':True,'firmware_artifact_created':False,'flash_ready':False}
    (HERE/'metadata-checks.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps({'valid_fixtures':len(results),'malformed_rejected':len(rejects),'independent_java_parse':'passed','firmware_artifact_created':False}))

if __name__=='__main__':main()
