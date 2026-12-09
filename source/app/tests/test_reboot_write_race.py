"""Actual bench engine plus extracted Activity callbacks; API stubs only, no BLE/device calls."""
from pathlib import Path
import ast,json,subprocess,tempfile
A=Path(__file__).resolve().parents[1];S=A/'src/com/bako/ringlab';source=(S/'FirmwareActivity.java').read_text()
def method(signature):
 start=source.index(signature);end=source.index('{',start)+1;depth=1
 while depth:depth+=(source[end]=='{')-(source[end]=='}');end+=1
 return source[start:end]
def fixture(path,stop):
 nodes=[]
 for n in ast.parse(path.read_text()).body:
  if stop(n):break
  nodes.append(n)
 ns={'__file__':str(path)};exec(compile(ast.Module(body=nodes,type_ignores=[]),str(path),'exec'),ns);return ns['java']
# Reuse the exact10->11 bench engine fixture and current-GATT callback API stubs.
bench=fixture(A/'tests/test_original_charger_bench.py',lambda n:isinstance(n,ast.With))
stubs=fixture(A/'tests/test_write_evidence.py',lambda n:isinstance(n,ast.Assign)and any(isinstance(t,ast.Name)and t.id=='runs'for t in n.targets)).split('public class WriteCheck{',1)[0]
stubs=stubs.replace('import java.util.*;','import java.util.*;import java.nio.file.*;')
stubs=stubs.replace('static final int GATT_SUCCESS=0;','static final int GATT_SUCCESS=0;boolean discoverServices(){return true;}')
stubs=stubs.replace('class BluetoothGattCallback{','class BluetoothGattCallback{void onConnectionStateChange(BluetoothGatt g,int r,int s){}')
java='package com.bako.ringlab;\n'+stubs+r'''
class BluetoothProfile{static final int STATE_DISCONNECTED=0,STATE_CONNECTED=2;}
public class RebootRaceCheck{
 static int checks;static void ok(boolean v,String why){checks++;if(!v)throw new AssertionError(why);}
 static D18Check.Port submitted5()throws Exception{
  D18Check.Port p=new D18Check.Port();ok(p.engine.attestExternalBenchPower(D18Check.exact,true)&&p.engine.startExperimental(D18Check.exact,true),"exact09 bench start");
  int commands=0;while(!p.engine.transferFinalized()){ok(commands++<(D18Check.exact.length()+1023)/1024+4,"bounded transfer");byte[] f=p.frame();p.ack(f[1]&255,0);}
  ok(p.engine.acknowledgedBytes()==D18Check.exact.length()&&p.writes.get(p.cursor).b[1]==5,"full DATA and valid ACK4 before unaccepted CMD5");return p;
 }
 static class UI{
  int writeCallbackResult=-1,writeCallbackInstanceId=-1;long writeCallbackSessionId=-1,writeCallbackOtaAttemptId=-1,otaAttemptId,otaAttemptSessionId=1,sessionId=1;
  String writeCallbackUuid="",writeCallbackStep="",message="";boolean writeCallbackOtaTxMatch,writeCallbackPendingOta,destroyed,batteryAccepted,batteryReceived;
  int connectionResult=-1,connectionState=-1,lastDisconnectResult=-1,lastDisconnectState=-1;long connectionSessionId=-1,lastDisconnectSessionId=-1;
  Object ownerProbe;Runnable ownerProbeAccepted,acceptedWrite;enum Step{NONE,OTA_FRAGMENT,BATTERY_WRITE,BATTERY_REPLY,OWNER_STATUS}Step step=Step.OTA_FRAGMENT;
  Handler handler=new Handler();BluetoothGatt gatt=new BluetoothGatt();BluetoothGattCharacteristic otaTx=new BluetoothGattCharacteristic(FirmwareTransfer.WRITE_UUID,40),uartTx=new BluetoothGattCharacteristic("6e400002-b5a3-f393-e0a9-e50e24dcca9e",17);
  FirmwareTransfer transfer;int aborts,closes,exports,refreshes,scheduledReadbacks;
 __READBACK_STATE__
 void scheduleReadback(FirmwareTransfer candidate,long session){
  ok(candidate==transfer&&session==sessionId&&gatt==null,"automatic readback uses the active transfer after closing GATT");
  scheduledReadbacks++;
 }
  UI(D18Check.Port p){transfer=p.engine;acceptedWrite=p.writes.get(p.cursor).accepted;otaAttemptId=p.writes.size();}
  void notificationDiagnostic(String e,BluetoothGatt g,BluetoothGattCharacteristic c,Object d,int r){}void exportState(){exports++;}void refresh(){refreshes++;}void waitFor(Step s){step=s;}void finishBattery(){}boolean ownerProbeCurrent(){return false;}
  void closeGatt(){closes++;gatt=null;acceptedWrite=null;step=Step.NONE;}
 __ABORT__
  BluetoothGattCallback callback=new BluetoothGattCallback(){__WRITE_CALLBACK__
 __CONNECTION_CALLBACK__};
 }
 static void error(UI u){u.callback.onCharacteristicWrite(u.gatt,u.otaTx,133);u.handler.drain();}
 static boolean ev(D18Check.Port p,String key){return Boolean.TRUE.equals(p.engine.evidence().get(key));}
 public static void main(String[]args)throws Exception{
  D18Check.assets=Paths.get(args[0]);D18Check.exact=FirmwareImage.parse(Files.readAllBytes(D18Check.assets.resolve("firmware/trial/BENCH_ORIGINAL_CHARGER_BATTERY_ONLY_RT11C_1.04.12_261130.bin")));
  D18Check.Port p=submitted5();UI u=new UI(p);BluetoothGatt link=u.gatt;int writes=p.writes.size();error(u);
  ok(u.aborts==0&&u.closes==0&&u.gatt==link&&u.acceptedWrite==null&&u.step==UI.Step.NONE,"qualified error retains GATT, clears only pending UI write");
  ok(p.engine.state()==FirmwareTransfer.State.WAITING_DISCONNECT&&p.timers.size()==1&&p.timerDelays.get(p.timers.get(0))==35000L,"error waits bounded35s");
  ok(ev(p,"cmd4_ack_success")&&ev(p,"cmd5_submitted")&&!ev(p,"cmd5_att_accepted")&&!ev(p,"disconnect_observed")&&!ev(p,"verified"),"133 fabricates no ATT/disconnect/success evidence");
  ok(u.writeCallbackResult==133&&u.writeCallbackOtaTxMatch&&u.writeCallbackOtaAttemptId==u.otaAttemptId,"raw current callback evidence retained");
  u.callback.onConnectionStateChange(link,0,BluetoothProfile.STATE_DISCONNECTED);u.handler.drain();
  ok(u.closes==1&&p.engine.state()==FirmwareTransfer.State.WAITING_READBACK&&ev(p,"disconnect_observed")&&!ev(p,"cmd5_att_accepted"),"actual disconnect callback survives before close");
  ok(u.scheduledReadbacks==1,"one automatic readback requested after reboot disconnect");
  p.current=D18Check.readback(2);ok(p.engine.onReadback(p.current)&&p.engine.state()==FirmwareTransfer.State.BENCH_RECONNECT_OBSERVED,"exact07 fresh bench readback stays BENCH");
  ok(!ev(p,"verified")&&!ev(p,"activation_verified")&&!ev(p,"boot_verified")&&p.writes.size()==writes,"no success or retries/resends from133");
  p=submitted5();u=new UI(p);BluetoothGatt wrongTargetLink=u.gatt;error(u);u.callback.onConnectionStateChange(wrongTargetLink,0,BluetoothProfile.STATE_DISCONNECTED);u.handler.drain();p.current=D18Check.ready(2);
  ok(!p.engine.onReadback(p.current)&&p.engine.state()==FirmwareTransfer.State.FAILED&&!ev(p,"verified"),"fresh06 readback cannot substitute selected07");
  p=submitted5();u=new UI(p);writes=p.writes.size();error(u);int resendRound=0;
  while((p.engine.state()==FirmwareTransfer.State.WAITING_DISCONNECT||p.engine.state()==FirmwareTransfer.State.TRANSFERRING)&&resendRound++<12&&p.timers.size()>0){p.timers.get(0).run();}
  ok(p.engine.state()==FirmwareTransfer.State.FAILED&&p.engine.status().contains("unknown")&&!ev(p,"disconnect_observed")&&!ev(p,"cmd5_att_accepted"),"bounded resends exhaust to unknown outcome without fabricated evidence");
  ok(p.writes.size()>writes&&resendRound>0,"no-disconnect/cmd5 timeout resends bounded CMD5 instead of zero-resend give-up");
  p=submitted5();u=new UI(p);u.callback.onCharacteristicWrite(u.gatt,u.otaTx,0);u.handler.drain();
  ok(p.engine.state()==FirmwareTransfer.State.WAITING_DISCONNECT&&ev(p,"cmd5_att_accepted")&&p.engine.status().equals("Reboot requested; waiting for disconnect and firmware readback")&&p.timerDelays.get(p.timers.get(0))==35000L,"accepted CMD5 behavior/status/deadline retained");
  p=new D18Check.Port();ok(p.engine.attestExternalBenchPower(D18Check.exact,true)&&p.engine.startExperimental(D18Check.exact,true),"data case start");p.frame();p.ack(1,0);p.frame();p.ack(2,0);u=new UI(p);writes=p.writes.size();error(u);
  ok(u.aborts==1&&u.closes==1&&p.engine.state()==FirmwareTransfer.State.FAILED&&p.writes.size()==writes,"DATA133 still fails without retry");
  for(int fault=0;fault<7;fault++){
   p=submitted5();u=new UI(p);writes=p.writes.size();BluetoothGattCharacteristic c=u.otaTx;
   if(fault==4)c=new BluetoothGattCharacteristic(FirmwareTransfer.WRITE_UUID,40);
   if(fault==5)c=u.uartTx;
   if(fault==6)u.acceptedWrite=null;
   u.callback.onCharacteristicWrite(u.gatt,c,133);
   if(fault==0)u.otaAttemptId++;
   if(fault==1)u.acceptedWrite=()->{};
   if(fault==2)u.sessionId++;
   if(fault==3)u.otaAttemptSessionId++;
   u.handler.drain();ok(u.aborts==1&&u.closes==1&&p.engine.state()!=FirmwareTransfer.State.WAITING_DISCONNECT&&!ev(p,"cmd5_att_accepted")&&p.writes.size()==writes,"stale attempt/Runnable/session or wrong characteristic/pending error refused"+fault);
   if(p.engine.state()!=FirmwareTransfer.State.FAILED)p.timers.get(0).run();ok(p.engine.state()==FirmwareTransfer.State.FAILED,"refused callback never becomes success");
  }
  for(String key:new String[]{"cmd4AckSuccess","cmd5Submitted"}){
   p=submitted5();u=new UI(p);java.lang.reflect.Field f=FirmwareTransfer.class.getDeclaredField(key);f.setAccessible(true);f.setBoolean(p.engine,false);error(u);
   ok(u.aborts==1&&p.engine.state()==FirmwareTransfer.State.FAILED&&!ev(p,"cmd5_att_accepted"),"missing retained prerequisite refuses reboot-error exception: "+key);
  }
  p=submitted5();u=new UI(p);u.callback.onCharacteristicWrite(new BluetoothGatt(),u.otaTx,133);u.handler.drain();ok(u.aborts==0&&u.closes==0&&u.writeCallbackResult==-1&&p.engine.state()==FirmwareTransfer.State.TRANSFERRING,"old GATT remains ignored, not admitted");
  System.out.println("Reboot write race PASS:"+checks+" checks; exact07/engine+extractedcallbacks,133-disconnect-freshBENCHreadback,35sunknown/noresend,acceptedpath,DATA/stale/session/characteristic/Runnable refusal");
 }
}'''
java=java.replace('__READBACK_STATE__',method('private boolean flashBusy()')+method('private boolean awaitingReadback()')).replace('__ABORT__',method('private void abort(String reason)').replace('private void abort(String reason) {','private void abort(String reason) {aborts++;')).replace('__WRITE_CALLBACK__',method('@Override public void onCharacteristicWrite(')).replace('__CONNECTION_CALLBACK__',method('@Override public void onConnectionStateChange('))
# The existing engine fixture owns its scheduler; record delays for precise deadline assertions.
bench=bench.replace('int cursor;boolean failSend;','int cursor;boolean failSend;Map<Runnable,Long> timerDelays=new HashMap<>();').replace('else timers.add(r);','else{timers.add(r);timerDelays.put(r,delay);}')
runs=[]
with tempfile.TemporaryDirectory(prefix='d24-reboot-race-',dir='/tmp')as folder:
 t=Path(folder);(t/'D18Check.java').write_text(bench);(t/'RebootRaceCheck.java').write_text(java)
 for command in [['javac','--release','8','-d',str(t),*[str(S/n)for n in ['Protocol.java','FirmwareImage.java','FirmwareTransfer.java','FirmwareCatalog.java']],str(t/'D18Check.java'),str(t/'RebootRaceCheck.java')],['java','-cp',str(t),'com.bako.ringlab.RebootRaceCheck',str(A/'assets')],['java','-cp',str(t),'com.bako.ringlab.D18Check',str(A/'assets'),'/home/bako/ring/analysis/android-d24-reboot-race/candidate-root/android/assets']]:
  result=subprocess.run(command,capture_output=True,text=True,timeout=60);runs.append(dict(command=command,returncode=result.returncode,stdout=result.stdout,stderr=result.stderr));assert result.returncode==0,result.stdout+result.stderr
report=A.parents[1]/'checks';report.mkdir(exist_ok=True);(report/'reboot-write-race.json').write_text(json.dumps(dict(passed=True,runs=runs,device_access=False,APK_built=False),indent=2)+'\n')
for run in runs[1:]:print(run['stdout'].strip())
