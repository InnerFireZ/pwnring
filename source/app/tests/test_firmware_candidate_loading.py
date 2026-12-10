#!/usr/bin/env python3
"""Exercise real candidate loading using approvals confined to a temporary source copy."""
from pathlib import Path
import hashlib
import struct
import subprocess
import tempfile

ROOT=Path(__file__).resolve().parents[1]
SOURCE=ROOT/'src/com/bako/ringlab'
image_source=(SOURCE/'FirmwareImage.java').read_text()
empty='private static final Release[] RELEASES = {};'
assert image_source.count(empty)==1, 'Production approval list must remain empty'


def fixture(hardware, version):
    data=bytearray(0x2800)
    data[0x450:]=bytes((i*17+31)&255 for i in range(0x450,len(data)))
    for at,value in [(0,0x81bdc3e5),(4,len(data)-80),(8,len(data)-80),
                     (0x58,len(data)-0x450),(0x6c,0x826400),(0x78,0x826000)]:
        struct.pack_into('<I',data,at,value)
    for at,value in [(16,version),(48,hardware)]:
        data[at:at+len(value)]=value.encode('ascii')
    struct.pack_into('<H',data,0x52,0x0901)
    data[452:484]=hashlib.sha256(data[92:452]+data[484:832]+data[1088:]).digest()
    struct.pack_into('<I',data,12,sum(data[80:]))
    return bytes(data)


def extract(text,signature):
    start=text.index(signature)
    end=text.index('{',start)+1
    depth=1
    while depth:
        depth+=(text[end]=='{')-(text[end]=='}')
        end+=1
    return text[start:end]


hardware='RT11C_V1.0'
installed='RT11C_1.00.12_250610'
target='RT11C_1.04.01_251215'
package=fixture(hardware,target)
digest=hashlib.sha256(package).hexdigest()
# These entries are compiled only under /tmp; no production source or asset changes.
releases=[(digest,hardware,installed,target,20),
          (digest,hardware,'RT11C_1.00.18_251215',target,244),
          (digest,hardware,'RT11C_1.00.13_250610',target,19),
          (digest,hardware,'RT11C_1.00.14_250610',target,245),
          (digest,hardware,'RT11C_1.00.15_250610','RT11C_1.03.07_260424',20),
          (digest,hardware,'RT11C_1.02.01_260424',target,20),
          (digest,hardware,'RT11C_1.00.16_250610',target,20),
          (digest,hardware,'RT11C_1.00.16_250610',target,244),
          ('0'*63,hardware,'RT11C_1.00.19_250610',target,20),
          (digest,hardware,'RT11C_1.00.20_250610','../unreviewed',20),
          (digest,'RT11CR_V1.0','RT11CR_1.00.09_260424','RT11CR_1.04.01_260424',20)]
reviewed='private static final Release[] RELEASES = {'+','.join(
    'new Release("%s","%s","%s","%s",%d,false)' % r for r in releases)+'};'
activity=(SOURCE/'FirmwareActivity.java').read_text()
methods='\n'.join(extract(activity,s) for s in [
    'private void selectCatalogTarget()', 'private boolean candidateReady()'])
java=r'''
import com.bako.ringlab.*;
import java.io.*;
import java.nio.file.*;
import java.util.*;

public class FirmwareCandidateLoadingCheck {
 static final String HW="RT11C_V1.0",FROM="RT11C_1.00.12_250610",TO="RT11C_1.04.01_251215";
 static final String ASSET="firmware/releases/"+TO+".bin";
 static int checks;
 static byte[] exact;static Path assets;
 static void check(boolean value,String why){checks++;if(!value)throw new AssertionError(why);}
 interface Read {void run()throws IOException;}
 static void rejected(Read read)throws IOException {
  try{read.run();throw new AssertionError("Unreviewed/corrupt candidate accepted");}catch(IOException expected){checks++;}
 }
 static FirmwareCatalog.Assets bytes(byte[] data){return name->{check(name.equals(ASSET),"reviewed target asset path");return new ByteArrayInputStream(data);};}
 static class Tracking extends ByteArrayInputStream {
  boolean closed;boolean zero;int consumed;
  Tracking(byte[] data,boolean zero){super(data);this.zero=zero;}
  public synchronized int read(byte[] b,int at,int length){if(zero)return 0;int n=super.read(b,at,length);if(n>0)consumed+=n;return n;}
  public synchronized int read(){int value=super.read();if(value>=0)consumed++;return value;}
  public void close()throws IOException{closed=true;super.close();}
 }
 FirmwareCatalog.Entry target;
 FirmwareImage reference,image;
 String address="30:31:47:33:13:04",hardware=HW,firmware=FROM,betaTargetVersion=Protocol.ACCESSORY_FIRMWARE_28,message="";
 boolean missingCandidate,missingReference;int candidateReads,referenceReads;
 FirmwareCatalog.Assets getAssets(){return name->{
  if(name.startsWith("firmware/reference/")){
   referenceReads++;if(missingReference)throw new FileNotFoundException(name);
   return Files.newInputStream(assets.resolve(name));
  }
  candidateReads++;if(missingCandidate)throw new FileNotFoundException(name);
  if(name.startsWith("firmware/trial/"))return Files.newInputStream(assets.resolve(name));
  check(name.equals(ASSET),"activity reads reviewed asset");return new ByteArrayInputStream(exact);
 };}
'''+methods+r'''
 public static void main(String[] args)throws Exception {
  exact=Files.readAllBytes(Paths.get(args[0]));assets=Paths.get(args[1]);
  FirmwareCatalog.Entry entry=FirmwareCatalog.forHardware(HW);
  check(entry.candidateAvailable(FROM),"exact installed source has a reviewed candidate");
  FirmwareImage image=entry.loadCandidate(bytes(exact),FROM);
  check(image.isApprovedFor(HW,FROM)&&image.version.equals(TO),"loaded candidate independently approved");
  check(image.isApprovedFor("30:31:47:33:13:04",HW,FROM),"current-unit destination approved");
  for(String address:new String[]{null,"", "30:31:47:33:13:05", "30:31:47:33:13:04 "})
   check(!image.isApprovedFor(address,HW,FROM)&&image.blockReason(address,HW,FROM).contains("R11C_1304"),"different destination cannot use reviewed image");
  FirmwareTransferTest.Fake transfer=new FirmwareTransferTest.Fake();
  check(transfer.transfer.start(image,true)&&transfer.writes.size()==1&&transfer.transfer.flashStarted(),"current-unit reviewed transfer starts on fake port");
  FirmwareTransfer.Preflight wrong=new FirmwareTransfer.Preflight("30:31:47:33:13:05",HW,FROM,80,1000,1,244,true,true,true);
  FirmwareTransferTest.Fake other=new FirmwareTransferTest.Fake();other.current=wrong;
  check(!other.transfer.start(image,true)&&other.writes.isEmpty()&&!other.transfer.flashStarted()&&other.transfer.status().contains("R11C_1304"),"wrong unit rejected before any OTA write");
  transfer.current=wrong;transfer.writes.get(0).accepted.run();transfer.transfer.onAck(FirmwareTransferTest.ack(1,0),1);
  check(transfer.transfer.state()==FirmwareTransfer.State.FAILED&&transfer.writes.size()==1,"destination change stops next OTA command");
  check(!image.isApprovedFor(HW,"RT11C_1.00.17_251215"),"loaded candidate does not approve another source");
  check(entry.loadCandidate(bytes(exact),"RT11C_1.00.18_251215").isApprovedFor(HW,"RT11C_1.00.18_251215"),"244-byte reviewed fragment accepted");
  for(String source:new String[]{null,"",FROM+" ","RT11C_1.00.17_251215",
    "RT11C_1.00.13_250610","RT11C_1.00.14_250610","RT11C_1.00.15_250610",
    "RT11C_1.02.01_260424","RT11C_1.00.16_250610","RT11C_1.00.19_250610","RT11C_1.00.20_250610"}){
   check(!entry.candidateAvailable(source),"unreviewed/invalid/ambiguous source blocked");
   check(entry.loadCandidate(name->{throw new AssertionError("Blocked candidate touched assets");},source)==null,"no candidate means no asset read");
  }
  FirmwareCatalog.Entry old=FirmwareCatalog.forHardware("RT11CR_V1.0");
  check(!old.candidateAvailable(old.baseline)&&old.loadCandidate(name->{throw new AssertionError("Old hardware read candidate");},old.baseline)==null,"old ring remains offline even with fixture approval");
  rejected(()->entry.loadCandidate(name->{throw new FileNotFoundException(name);},FROM));
  rejected(()->entry.loadCandidate(name->null,FROM));
  byte[] corrupt=exact.clone();corrupt[corrupt.length-1]^=1;
  rejected(()->entry.loadCandidate(bytes(corrupt),FROM));
  rejected(()->entry.loadCandidate(bytes(Arrays.copyOf(exact,exact.length-1)),FROM));
  rejected(()->entry.loadCandidate(bytes(FirmwareImageTest.fixture(HW,"RT11C_1.04.02_251215")),FROM));
  rejected(()->entry.loadCandidate(bytes(FirmwareImageTest.fixture("RT11CR_V1.0","RT11CR_1.04.01_260424")),FROM));
  byte[] different=exact.clone();different[0x450]^=1;FirmwareImageTest.seal(different);
  check(FirmwareImage.parse(different).version.equals(TO),"wrong-hash fixture remains a valid package");
  rejected(()->entry.loadCandidate(bytes(different),FROM));
  rejected(()->entry.loadCandidate(name->Files.newInputStream(assets.resolve(entry.referenceAsset)),FROM));
  Tracking oversized=new Tracking(new byte[0x24054],false);
  rejected(()->entry.loadCandidate(name->oversized,FROM));
  check(oversized.consumed==0x24051&&oversized.closed,"bounded read stops at cap plus one and closes");
  Tracking zeros=new Tracking(exact,true);
  check(entry.loadCandidate(name->zeros,FROM).isApprovedFor(HW,FROM)&&zeros.closed,"zero-progress stream fallback and close");
  Tracking invalid=new Tracking(corrupt,false);rejected(()->entry.loadCandidate(name->invalid,FROM));
  check(invalid.closed,"parse failure closes asset");
  final boolean[] closed={false};
  InputStream broken=new InputStream(){public int read()throws IOException{throw new IOException("read failure");}public void close(){closed[0]=true;}};
  rejected(()->entry.loadCandidate(name->broken,FROM));check(closed[0],"read failure closes asset");

  FirmwareCandidateLoadingCheck screen=new FirmwareCandidateLoadingCheck();screen.selectCatalogTarget();
  check(screen.candidateReady()&&screen.image!=screen.reference&&screen.candidateReads==1&&screen.referenceReads==1,"real activity selects reviewed candidate separately from reference");
  screen.address="30:31:47:33:13:05";
  check(!screen.candidateReady(),"activity keeps another unit read-only with matching hardware/source");
  screen.selectCatalogTarget();
  check(screen.reference!=null&&screen.image!=null&&!screen.candidateReady(),"another unit can read reference/identity but cannot prepare installation");
  screen.address="30:31:47:33:13:04";
  screen.missingCandidate=true;screen.selectCatalogTarget();
  check(!screen.candidateReady()&&screen.image==null&&screen.message.contains("disabled"),"missing candidate clears previous approval");
  screen.missingCandidate=false;screen.selectCatalogTarget();byte[] original=exact;exact=corrupt;screen.selectCatalogTarget();
  check(screen.image==null&&!screen.candidateReady()&&screen.message.contains("disabled"),"corrupt candidate clears previous approval");
  exact=original;screen.selectCatalogTarget();screen.missingReference=true;screen.selectCatalogTarget();
  check(screen.image==null&&!screen.candidateReady()&&screen.reference==null,"bad reference clears previous candidate");
  screen=new FirmwareCandidateLoadingCheck();screen.firmware="RT11C_1.00.17_251215";screen.selectCatalogTarget();
  check(screen.reference!=null&&screen.image!=null&&screen.candidateReady()&&screen.image.version.equals(Protocol.ACCESSORY_FIRMWARE_28)&&screen.candidateReads==1,"stock source selects the exact FW28 experimental route");
  screen=new FirmwareCandidateLoadingCheck();screen.hardware="RT11CR_V1.0";screen.firmware=old.baseline;screen.selectCatalogTarget();
  check(screen.reference!=null&&screen.image==null&&!screen.candidateReady()&&screen.candidateReads==0,"activity keeps old ring offline");
  screen=new FirmwareCandidateLoadingCheck();screen.selectCatalogTarget();screen.hardware="unknown";screen.selectCatalogTarget();
  check(screen.target==null&&screen.reference==null&&screen.image==null&&!screen.candidateReady(),"unknown hardware clears candidate and reference");
  System.out.println("Firmware candidate loading PASS: "+checks+" checks; temporary reviewed fixture, exact destination/source/hash/hardware/target, bounded reads, invalid/missing assets and activity reset/offline guards.");
 }
}
'''
with tempfile.TemporaryDirectory(prefix='pwnring-candidate-load-',dir='/tmp') as directory:
    build=Path(directory)
    image=build/'FirmwareImage.java'
    image.write_text(image_source.replace(empty,reviewed))
    test=build/'FirmwareCandidateLoadingCheck.java'
    test.write_text(java)
    data=build/'candidate.bin'
    data.write_bytes(package)
    subprocess.run(['javac','--release','8','-d',str(build),str(image),str(SOURCE/'Protocol.java'),
                    str(SOURCE/'FirmwareCatalog.java'),str(SOURCE/'FirmwareTransfer.java'),
                    str(ROOT/'tests/FirmwareImageTest.java'),str(ROOT/'tests/FirmwareTransferTest.java'),str(test)],check=True,timeout=30)
    subprocess.run(['java','-cp',str(build),'FirmwareCandidateLoadingCheck',str(data),str(ROOT/'assets')],check=True,timeout=30)
assert (SOURCE/'FirmwareImage.java').read_text()==image_source, 'Production source changed during fixture test'
