#!/usr/bin/env python3
"""Real engine plus actual Activity evidence export; JSON/AtomicFile are models."""
from pathlib import Path
import json,subprocess,tempfile
ROOT=Path(__file__).resolve().parents[1];SRC=ROOT/'src/com/bako/ringlab';source=(SRC/'FirmwareActivity.java').read_text()
def method(signature):
 start=source.index(signature);end=source.index('{',start)+1;depth=1
 while depth:depth+=(source[end]=='{')-(source[end]=='}');end+=1
 return source[start:end]
methods='\n'.join(method(s) for s in ['private void writeFirmwareFile(','private void exportState()','private void selectCatalogTarget()'])
java=r'''import com.bako.ringlab.*;import java.io.*;import java.nio.file.*;import java.nio.charset.StandardCharsets;import java.util.*;
class JSONObject {
 static final Object NULL=new Object();Map<String,Object> data=new LinkedHashMap<>();JSONObject(){}JSONObject(Map<String,Object> m){data.putAll(m);}JSONObject put(String k,Object v){data.put(k,v);return this;}
 static String quote(String s){return "\""+s.replace("\\","\\\\").replace("\"","\\\"").replace("\n","\\n").replace("\r","\\r").replace("\t","\\t")+"\"";}
 static String value(Object v){if(v==null||v==NULL)return "null";if(v instanceof String)return quote((String)v);if(v instanceof Boolean||v instanceof Number)return v.toString();if(v instanceof JSONObject)return v.toString();throw new AssertionError("nonscalar evidence");}
 public String toString(){StringBuilder b=new StringBuilder("{");boolean first=true;for(Map.Entry<String,Object> e:data.entrySet()){if(!first)b.append(',');first=false;b.append(quote(e.getKey())).append(':').append(value(e.getValue()));}return b.append('}').toString();}
}
class AtomicFile {static boolean failBeforeRename;File path,temp;AtomicFile(File p){path=p;temp=new File(p+".new");}FileOutputStream startWrite()throws IOException{return new FileOutputStream(temp);}void finishWrite(FileOutputStream s)throws IOException{s.getFD().sync();s.close();if(failBeforeRename)throw new IOException("modeled atomic publication failure");Files.move(temp.toPath(),path.toPath(),StandardCopyOption.ATOMIC_MOVE,StandardCopyOption.REPLACE_EXISTING);}void failWrite(FileOutputStream s){try{s.close();}catch(IOException ignored){}temp.delete();}}
class SystemClock {static long elapsedRealtime(){return 123456;}}
public class FirmwareEvidenceActivityCheck {
 boolean lastOwnerProbeKnown;int lastOwnerProbeRole=-1,lastOwnerProbeSecurity=-1,lastOwnerProbeFlags=-1,lastOwnerProbeCore=-1,lastOwnerProbeToken=-1;long lastOwnerProbeSession=-1;
int writeCallbackResult=-1,writeCallbackInstanceId=-1,otaAttemptFragmentBytes=-1;long writeCallbackSessionId=-1,writeCallbackOtaAttemptId=-1,otaAttemptId,otaAttemptSessionId=-1;String writeCallbackUuid="",writeCallbackStep="",otaAttemptFragmentHex="";boolean writeCallbackOtaTxMatch,writeCallbackPendingOta;

 int connectionResult=-1,connectionState=-1,lastDisconnectResult=-1,lastDisconnectState=-1;long connectionSessionId=-1,lastDisconnectSessionId=-1;

 static int checks;static void check(boolean v,String why){checks++;if(!v)throw new AssertionError(why);}
 FirmwareTransfer transfer;FirmwareImage image,reference;FirmwareCatalog.Entry target;String message="Observed progress",address=FirmwareEvidenceTest.ADDR,hardware=FirmwareEvidenceTest.HW,firmware=FirmwareEvidenceTest.FROM,betaTargetVersion=Protocol.ACCESSORY_FIRMWARE;long sessionId=1,batteryAt=1000;int battery=80;boolean readback,batteryCheck=true;enum Step{NONE}Step step=Step.NONE;File directory;Path assets;
 File getFilesDir(){return directory;}FirmwareCatalog.Assets getAssets(){return name->Files.newInputStream(assets.resolve(name));}void refresh(){exportState();}
'''+methods+r'''
 public static void main(String[] args)throws Exception{
  Path assets=Paths.get(args[0]),out=Paths.get(args[1]);FirmwareEvidenceTest.selected=FirmwareImage.parse(Files.readAllBytes(assets.resolve("firmware/trial/EXPERIMENTAL_FIRST_BOOT_"+FirmwareEvidenceTest.TO+".bin")));
  FirmwareTransferTest.Fake p=FirmwareEvidenceTest.beforeCmd4();FirmwareEvidenceActivityCheck ui=new FirmwareEvidenceActivityCheck();ui.assets=assets;ui.directory=out.toFile();ui.transfer=p.transfer;ui.image=FirmwareEvidenceTest.selected;ui.exportState();
  String id=(String)p.transfer.evidence().get("transaction_id");Path progress=out.resolve("firmware-progress-"+id+".json"),receipt=out.resolve("firmware-install-"+id+".json");check(Files.exists(progress)&&!Files.exists(receipt),"unverified progress creates no final receipt");byte[] previous=Files.readAllBytes(progress);
  FirmwareEvidenceTest.cmd4(p);int writes=p.writes.size();AtomicFile.failBeforeRename=true;ui.exportState();AtomicFile.failBeforeRename=false;check(Arrays.equals(previous,Files.readAllBytes(progress))&&p.transfer.transferFinalized()&&p.writes.size()==writes&&!Files.exists(receipt),"atomic progress IO failure preserves old file and cannot change engine or send more data");ui.exportState();check(!Arrays.equals(previous,Files.readAllBytes(progress)),"successful atomic progress publish records accepted cmd4");
  p.now++;p.transfer.onDisconnected(1);ui.sessionId=2;ui.firmware=FirmwareEvidenceTest.TO;ui.readback=true;ui.selectCatalogTarget();check(ui.image==null&&!Files.exists(receipt),"retired source catalog selects no image before original engine readback without creating proof");
  p.now++;p.current=FirmwareEvidenceTest.pf(2,FirmwareEvidenceTest.TO);check(p.transfer.onReadback(p.current),"real engine reaches VERIFIED");ui.exportState();check(Files.exists(receipt),"only VERIFIED creates immutable final receipt");byte[] finalBytes=Files.readAllBytes(receipt);String text=new String(finalBytes,StandardCharsets.UTF_8);check(text.contains(FirmwareEvidenceTest.selected.sha256)&&text.contains("\"target_firmware\":\""+FirmwareEvidenceTest.TO+"\"")&&ui.image==null,"receipt binds engine selected image, never Activity NEXT candidate");
  ui.address="XX:XX:XX:XX:XX:XX";ui.hardware="RT11CR_V1.0";ui.firmware="different current selection";ui.exportState();ui.writeFirmwareFile(receipt.toFile(),"must not replace".getBytes(StandardCharsets.UTF_8),true);check(Arrays.equals(finalBytes,Files.readAllBytes(receipt)),"UI selection/export cannot replace immutable final receipt");
  ui.transfer=new FirmwareTransfer(new FirmwareTransferTest.Fake());ui.exportState();check(ui.transfer.evidence().isEmpty()&&Arrays.equals(finalBytes,Files.readAllBytes(receipt))&&Files.exists(progress),"new Activity/engine has no restored transaction; historical progress/final persist");
  for(int fault=0;fault<4;fault++){
   p=FirmwareEvidenceTest.beforeCmd4();FirmwareEvidenceActivityCheck failed=new FirmwareEvidenceActivityCheck();failed.assets=assets;failed.directory=Files.createDirectory(out.resolve("failure"+fault)).toFile();failed.transfer=p.transfer;
   if(fault<2){FirmwareEvidenceTest.acceptOne(p);if(fault==0)p.transfer.onAck(FirmwareTransfer.frame(4,new byte[]{1}),1);else p.timers.iterator().next().run();}
   else{FirmwareEvidenceTest.cmd4(p);p.transfer.onDisconnected(1);if(fault==2)p.transfer.onReadback(FirmwareEvidenceTest.pf(2,"RT11C_1.04.04_261129"));else p.timers.iterator().next().run();}
   failed.exportState();String failedId=(String)p.transfer.evidence().get("transaction_id");check(p.transfer.state()==FirmwareTransfer.State.FAILED&&new File(failed.directory,"firmware-progress-"+failedId+".json").exists()&&!new File(failed.directory,"firmware-install-"+failedId+".json").exists(),"cmd4 failure/lostACK/wrong target/readback timeout never publishes success");
  }
  check(Files.list(out).noneMatch(x->x.getFileName().toString().endsWith(".new")),"atomic exports leave no partial staging file");
  System.out.println("Firmware evidence persistence PASS:"+checks+" checks; actual export/catalog+real engine,atomic progress,VERIFIED-only immutable receipts,NEXTcandidate isolation,IO/failure/timeout/new-engine behavior; no devices.");
 }
}'''
with tempfile.TemporaryDirectory(prefix='firmware-evidence-') as temp:
 p=Path(temp);(p/'FirmwareEvidenceActivityCheck.java').write_text(java)
 subprocess.run(['javac','--release','8','-d',p,*[SRC/n for n in ['Protocol.java','FirmwareImage.java','FirmwareTransfer.java','FirmwareCatalog.java']],*[ROOT/'tests'/n for n in ['FirmwareImageTest.java','FirmwareTransferTest.java','FirmwareEvidenceTest.java']],p/'FirmwareEvidenceActivityCheck.java'],check=True,timeout=30)
 subprocess.run(['java','-cp',p,'FirmwareEvidenceTest',Path('/home/bako/ring/analysis/android-d24-reboot-race/candidate-root/android/assets')],check=True,timeout=30)
 subprocess.run(['java','-cp',p,'FirmwareEvidenceActivityCheck',Path('/home/bako/ring/analysis/android-d24-reboot-race/candidate-root/android/assets'),p],check=True,timeout=30)
 receipts=list(p.glob('firmware-install-*.json'));assert len(receipts)==1;r=json.loads(receipts[0].read_text());assert r['verified'] is True and r['state']=='VERIFIED' and r['target_firmware']=='RT11C_1.04.03_261129' and r['source_firmware']=='RT11C_1.04.02_261128' and r['cmd5_att_accepted'] is False and r['proof_method']=='ota_sdk_checksum_and_fresh_dis_readback' and r['full_native_uart_readback'] is False and r['replacement_ring_ready'] is False
 assert all(not list(f.glob('firmware-install-*.json')) for f in p.glob('failure*'))
