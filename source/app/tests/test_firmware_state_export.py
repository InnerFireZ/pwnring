#!/usr/bin/env python3
"""Real observation-only exporter: field completeness, file write and IO failure isolation."""
from pathlib import Path
import subprocess,tempfile
ROOT=Path(__file__).resolve().parents[1];src=(ROOT/'src/com/bako/ringlab/FirmwareActivity.java').read_text()
def method(signature):
 start=src.index(signature);end=src.index('{',start)+1;depth=1
 while depth:depth+=(src[end]=='{')-(src[end]=='}');end+=1
 return src[start:end]
java=r'''
import java.io.*;import java.nio.charset.StandardCharsets;import java.nio.file.*;import java.util.*;
class JSONObject {static final Object NULL=null;static Map<String,Object> last;Map<String,Object> m=new LinkedHashMap<>();JSONObject(){last=m;}JSONObject(Map<String,Object> v){m.putAll(v);last=m;}JSONObject put(String k,Object v){m.put(k,v);return this;}public String toString(){return m.toString();}}
class AtomicFile {File file,temp;AtomicFile(File f){file=f;temp=new File(f+".new");}FileOutputStream startWrite()throws IOException{return new FileOutputStream(temp);}void finishWrite(FileOutputStream out)throws IOException{out.getFD().sync();out.close();Files.move(temp.toPath(),file.toPath(),StandardCopyOption.ATOMIC_MOVE,StandardCopyOption.REPLACE_EXISTING);}void failWrite(FileOutputStream out){try{out.close();}catch(IOException ignored){}temp.delete();}}
class SystemClock {static long elapsedRealtime(){return 1234;}}
class FirmwareTransfer {enum State{TRANSFERRING,VERIFIED}State state(){return State.TRANSFERRING;}int acknowledgedBytes(){return 1024;}int totalBytes(){return 42648;}String status(){return "Actual transfer status";}boolean flashStarted(){return true;}boolean transferFinalized(){return false;}Map<String,Object> evidence(){return Collections.emptyMap();}}
public class FirmwareStateCheck {
 boolean lastOwnerProbeKnown;int lastOwnerProbeRole=-1,lastOwnerProbeSecurity=-1,lastOwnerProbeFlags=-1,lastOwnerProbeCore=-1,lastOwnerProbeToken=-1;long lastOwnerProbeSession=-1;
int writeCallbackResult=-1,writeCallbackInstanceId=-1,otaAttemptFragmentBytes=-1;long writeCallbackSessionId=-1,writeCallbackOtaAttemptId=-1,otaAttemptId,otaAttemptSessionId=-1;String writeCallbackUuid="",writeCallbackStep="",otaAttemptFragmentHex="";boolean writeCallbackOtaTxMatch,writeCallbackPendingOta;

 int connectionResult=-1,connectionState=-1,lastDisconnectResult=-1,lastDisconnectState=-1;long connectionSessionId=-1,lastDisconnectSessionId=-1;

 FirmwareTransfer transfer=new FirmwareTransfer();String message="Firmware bytes accepted",address="30:31:47:33:13:04",hardware="RT11C_V1.0",firmware="RT11C_1.00.12_250610";long sessionId=7,batteryAt=1000;int battery=80;boolean readback,batteryCheck=true;enum Step{OTA_FRAGMENT}Step step=Step.OTA_FRAGMENT;File directory;File getFilesDir(){return directory;}
'''+method('private void writeFirmwareFile(')+'\n'+method('private void exportState()')+r'''
 public static void main(String[] args)throws Exception{
  FirmwareStateCheck f=new FirmwareStateCheck();f.directory=new File(args[0]);f.exportState();Map<String,Object> v=JSONObject.last;
  Set<String> expected=new HashSet<>(Arrays.asList("state","status","acknowledgedBytes","totalBytes","sessionId","address","hardware","firmware","battery","batteryReadAtMs","batteryCheck50Percent","flashStarted","finalized","readback","step","updatedAtMs","transaction","connectionResult","connectionState","connectionSessionId","lastDisconnectResult","lastDisconnectState","lastDisconnectSessionId","lastOwnerProbeKnown","lastOwnerProbeRole","lastOwnerProbeSecurity","lastOwnerProbeFlags","lastOwnerProbeCore","lastOwnerProbeSession","lastOwnerProbeToken","writeCallbackResult","writeCallbackUuid","writeCallbackInstanceId","writeCallbackStep","writeCallbackSessionId","writeCallbackOtaTxMatch","writeCallbackPendingOta","writeCallbackOtaAttemptId","otaAttemptId","otaAttemptSessionId","otaAttemptFragmentBytes","otaAttemptFragmentHex"));if(!v.keySet().equals(expected)||!v.get("state").equals("TRANSFERRING")||!v.get("status").equals("Firmware bytes accepted")||!v.get("acknowledgedBytes").equals(1024)||!v.get("totalBytes").equals(42648)||!v.get("sessionId").equals(7L)||!v.get("batteryCheck50Percent").equals(true)||!v.get("flashStarted").equals(true)||!v.get("finalized").equals(false)||v.get("transaction")!=null)throw new AssertionError("live fields");
  for(String key:Arrays.asList("connectionResult","connectionState","connectionSessionId","lastDisconnectResult","lastDisconnectState","lastDisconnectSessionId"))if(((Number)v.get(key)).longValue()!=-1)throw new AssertionError("unset callback evidence");
  f.message="Ring operation timed out; no automatic retry will be made";f.exportState();if(!JSONObject.last.get("status").equals(f.message))throw new AssertionError("operation reason overwritten by stale transfer status");
  if(Files.size(new File(f.directory,"firmware-state.json").toPath())==0)throw new AssertionError("empty output");
  FirmwareTransfer same=f.transfer;File blocked=new File(args[0],"blocked");Files.write(blocked.toPath(),new byte[]{1});f.directory=new File(blocked,"child");f.exportState();if(f.transfer!=same||!f.transfer.flashStarted()||f.transfer.acknowledgedBytes()!=1024)throw new AssertionError("IO changed transport");
  f.transfer=null;f.exportState();if(!JSONObject.last.get("state").equals("NONE")||!JSONObject.last.get("totalBytes").equals(0)||!JSONObject.last.get("flashStarted").equals(false))throw new AssertionError("idle state");
  System.out.println("Firmware state export PASS:15 preserved fields plus transaction slot, current operation reason, atomic file write, idle state and IO failure isolation; JSON/AtomicFile APIs modeled.");
 }
}'''
with tempfile.TemporaryDirectory(prefix='pwn-fw-state-',dir='/tmp') as d:
 p=Path(d);(p/'FirmwareStateCheck.java').write_text(java);subprocess.run(['javac','--release','8','-d',d,str(p/'FirmwareStateCheck.java')],check=True,timeout=30);subprocess.run(['java','-cp',d,'FirmwareStateCheck',d],check=True,timeout=30)
