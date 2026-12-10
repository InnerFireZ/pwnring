#!/usr/bin/env python3
"""Real engine plus extracted Activity timeout/error/export callbacks; no device calls."""
from pathlib import Path
import ast,subprocess,tempfile
HERE=Path(__file__).resolve().parent;ANDROID=HERE.parent;ROOT=ANDROID.parent;SRC=ANDROID/'src/com/bako/ringlab'
activity=(SRC/'FirmwareActivity.java').read_text()
def extract(signature,offset=0):
 start=activity.index(signature,offset);end=activity.index('{',start)+1;depth=1
 while depth:depth+=(activity[end]=='{')-(activity[end]=='}');end+=1
 return activity[start:end]
# Reuse Port framing/acceptance helper without executing the existing trial suite.
fixture=ANDROID/'tests/test_firmware_trial.py';tree=ast.parse(fixture.read_text());prefix=[]
for node in tree.body:
 if isinstance(node,ast.With):break
 prefix.append(node)
ns={'__file__':str(fixture)};exec(compile(ast.Module(body=prefix,type_ignores=[]),str(fixture),'exec'),ns)
base=ns['java'].split(' public static void main(String[]args)throws Exception{',1)[0].replace('import java.util.*;', 'import java.util.*;import java.nio.charset.StandardCharsets;')
methods='\n'.join(extract(s) for s in ['private boolean awaitingReadback()', 'private void scheduleReadback(', 'private void waitFor(Step next)','private void clearWait()','private void closeGatt()','private void abort(String reason)','private void writeFirmwareFile(','private void exportState()'])
methods+=extract('@Override public void changed()',activity.index('private void newTransfer()')).replace('@Override public void changed()', 'void transferChanged()')
base=base.replace('public void changed(){}','Runnable changedCallback; public void changed(){if(changedCallback!=null)changedCallback.run();}')
base=base.replace('List<Runnable>timers=new ArrayList<>();','List<Runnable>timers=new ArrayList<>();Map<Runnable,Long> timerDelays=new HashMap<>();')
base=base.replace('else timers.add(a);','else{timers.add(a);timerDelays.put(a,delay);}')
ui=r'''
class JSONObject {static final Object NULL=null;static Map<String,Object> last;Map<String,Object> data=new LinkedHashMap<>();JSONObject(){last=data;}JSONObject(Map<String,Object> m){data.putAll(m);last=data;}JSONObject put(String k,Object v){data.put(k,v);return this;}public String toString(){return data.toString();}}
class AtomicFile {File file,temp;AtomicFile(File f){file=f;temp=new File(f+".new");}FileOutputStream startWrite()throws IOException{return new FileOutputStream(temp);}void finishWrite(FileOutputStream out)throws IOException{out.getFD().sync();out.close();Files.move(temp.toPath(),file.toPath(),StandardCopyOption.ATOMIC_MOVE,StandardCopyOption.REPLACE_EXISTING);}void failWrite(FileOutputStream out){try{out.close();}catch(IOException ignored){}temp.delete();}}
class SystemClock {static long elapsedRealtime(){return 10000;}}
class BluetoothGatt {void disconnect(){}void close(){}}
class Handler {Map<Runnable,Long> jobs=new LinkedHashMap<>();void postDelayed(Runnable r,long delay){jobs.put(r,delay);}void removeCallbacks(Runnable r){jobs.remove(r);}void advance(long delay){for(Runnable r:new ArrayList<>(jobs.keySet()))if(jobs.get(r)==delay){jobs.remove(r);r.run();}}}
class ReadbackUI {
 boolean lastOwnerProbeKnown;int lastOwnerProbeRole=-1,lastOwnerProbeSecurity=-1,lastOwnerProbeFlags=-1,lastOwnerProbeCore=-1,lastOwnerProbeToken=-1;long lastOwnerProbeSession=-1;
int writeCallbackResult=-1,writeCallbackInstanceId=-1,otaAttemptFragmentBytes=-1;long writeCallbackSessionId=-1,writeCallbackOtaAttemptId=-1,otaAttemptId,otaAttemptSessionId=-1;String writeCallbackUuid="",writeCallbackStep="",otaAttemptFragmentHex="";boolean writeCallbackOtaTxMatch,writeCallbackPendingOta;

 int connectionResult=-1,connectionState=-1,lastDisconnectResult=-1,lastDisconnectState=-1;long connectionSessionId=-1,lastDisconnectSessionId=-1;
 FirmwareTransfer transfer;String message="",address=TrialCheck.ADDR,hardware="",firmware="";long sessionId=2,batteryAt=-1;int battery=-1,attPayload=20;boolean destroyed,preparing,servicesVerified,otaSubscribed,exclusiveConnection,readback=true,batteryCheck=true;Object acceptedWrite;BluetoothGatt gatt=new BluetoothGatt();Handler handler=new Handler();Runnable operationTimeout;enum Step{NONE,HARDWARE}Step step=Step.NONE;File directory;
 String linkHint(){return exclusiveConnection?"":" · Android Bluetooth is holding the ring as an input device — open its settings and Unpair it, then tap Check ring again";}
 boolean finishing;int readbackConnects;
 boolean isFinishing(){return finishing;}
 void connectSelected(boolean forReadback){if(!forReadback)throw new AssertionError();readbackConnects++;}
 void schedule(long observedSession){scheduleReadback(transfer,observedSession);}
 void clearOwnerProbe(){} File getFilesDir(){return directory;}void refresh(){exportState();}void startRead(){waitFor(Step.HARDWARE);}
 METHODS
}
'''
main=r'''
 public static void main(String[]args)throws Exception{
  assets=Paths.get(args[0]);original=Files.readAllBytes(assets.resolve("firmware/trial/EXPERIMENTAL_FIRST_BOOT_"+TO+".bin"));
  Port p=syntheticEngine();check(!exact().isExperimentalFor(ADDR,HW,FROM)&&!exact().isApprovedFor(ADDR,HW,FROM),"test-only private engine fixture grants no production authorization");
  int commands=0;while(p.engine.state()==FirmwareTransfer.State.TRANSFERRING){check(commands++<50,"bounded framing");byte[] frame=p.frame();if((frame[1]&255)!=5)check(p.engine.onAck(FirmwareTransfer.frame(frame[1]&255,new byte[]{0}),1),"engine ACK");}
  p.engine.onDisconnected(1);check(p.engine.state()==FirmwareTransfer.State.WAITING_READBACK,"real finalized/disconnected engine");
  String prior=p.engine.status();int writes=p.writes.size();ReadbackUI u=new ReadbackUI();u.directory=new File(args[1]);u.transfer=p.engine;u.message=prior;p.changedCallback=u::transferChanged;
  u.startRead();u.handler.advance(10000);
  check(p.engine.state()==FirmwareTransfer.State.WAITING_READBACK&&p.timers.size()==1&&p.timerDelays.get(p.timers.get(0))==120000L,"10s identity failure cannot fabricate boot verdict or terminate final readback timer");
  check(u.step==ReadbackUI.Step.NONE&&u.gatt==null&&u.operationTimeout==null,"operation closes connection and timeout");
  check(u.message.contains("Ring operation timed out")&&JSONObject.last.get("status").equals(u.message),"operation reason survives UI and real exporter");
  check(JSONObject.last.get("state").equals("WAITING_READBACK")&&JSONObject.last.get("hardware").equals("")&&JSONObject.last.get("firmware").equals(""),"timeout is no boot verdict");
  u.sessionId=3;u.schedule(3);u.sessionId=4;u.handler.advance(3000);
  check(u.readbackConnects==0,"manual readback supersedes the queued connection");
  u.schedule(4);u.finishing=true;u.handler.advance(3000);
  check(u.readbackConnects==0,"leaving the screen suppresses the scheduled connection");
  u.finishing=false;u.schedule(4);u.handler.advance(3000);
  check(u.readbackConnects==1,"a current waiting transfer starts the identity read automatically");
  u.schedule(4);
  p.engine.onTransportError(1);check(p.engine.state()==FirmwareTransfer.State.WAITING_READBACK,"even initial-session error is ignored in readback state");
  p.timers.get(0).run();check(p.engine.state()==FirmwareTransfer.State.FAILED&&p.engine.status().equals("Post-reboot readback timed out; firmware is not verified"),"120s terminal result is unverified, not proof of boot failure");
  u.handler.advance(3000);check(u.readbackConnects==1,"terminal evidence suppresses the queued connection");
  check(p.writes.size()==writes,"zero additional commands/retries during diagnosis");
  check(JSONObject.last.get("state").equals("FAILED")&&JSONObject.last.get("status").equals(p.engine.status()),"actual changed callback exports final unverified result");
  System.out.println("Firmware readback error PASS: actual10s operation reason/UI/export, unchanged120s unverified deadline, original/new session guards, zero retries or extra writes");
 }
}
'''
with tempfile.TemporaryDirectory(prefix='pwn-readback-reason-',dir='/tmp') as tmp:
 java=base+main+ui.replace('METHODS',methods)
 p=Path(tmp);(p/'TrialCheck.java').write_text(java)
 subprocess.run(['javac','--release','8','-d',tmp,*[str(SRC/n) for n in ['Protocol.java','FirmwareImage.java','FirmwareTransfer.java','FirmwareCatalog.java']],str(p/'TrialCheck.java')],check=True,timeout=30)
 subprocess.run(['java','-cp',tmp,'com.bako.ringlab.TrialCheck',str(Path('/home/bako/ring/analysis/android-d24-reboot-race/candidate-root/android/assets')),tmp],check=True,timeout=30)
