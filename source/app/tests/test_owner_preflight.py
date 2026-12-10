"""Actual Activity owner-preflight methods + unchanged HidTransfer/OTA engine, host boundaries only."""
from pathlib import Path
import subprocess,tempfile,json,hashlib
A=Path(__file__).resolve().parents[1];S=A/'src/com/bako/ringlab';src=(S/'FirmwareActivity.java').read_text()
def method(sig):
 start=src.index(sig);i=src.index('{',start)+1;d=1
 while d:d+=(src[i]=='{')-(src[i]=='}');i+=1
 return src[start:i]
methods='\n'.join(method(x)for x in ['private boolean ownerProbeCurrent(', 'private void beginOwnerProbe(', 'private void ownerProbeChanged(', 'private void finishOwnerProbe(', 'private void clearOwnerProbe(', 'private void waitFor(', 'private void clearWait(', 'private void closeGatt(', 'private void subscribe(', 'private void write('])
callbacks='\n'.join(method(x)for x in ['@Override public void onDescriptorWrite(', '@Override public void onCharacteristicWrite(', 'private void notification(BluetoothGatt'])
java=r"""package com.bako.ringlab;
import java.util.*;import java.nio.file.*;
class Build{static class VERSION{static int SDK_INT=33;}}
class SystemClock{static long elapsedRealtime(){return 1000;}}
class BluetoothStatusCodes{static int SUCCESS=0;}
class WindowManager{static class LayoutParams{static int FLAG_KEEP_SCREEN_ON=128;}}
class Window{void addFlags(int n){}}
class Handler{List<Runnable>timers=new ArrayList<>();ArrayDeque<Runnable>q=new ArrayDeque<>();void post(Runnable r){q.add(r);}void postDelayed(Runnable r,long n){timers.add(r);}void removeCallbacks(Runnable r){timers.remove(r);}void drain(){while(!q.isEmpty())q.remove().run();}}
class BluetoothGattCharacteristic{static final int WRITE_TYPE_DEFAULT=2,WRITE_TYPE_NO_RESPONSE=1;UUID uuid;int instance;byte[] value;int type;BluetoothGattCharacteristic(UUID u,int n){uuid=u;instance=n;}UUID getUuid(){return uuid;}int getInstanceId(){return instance;}void setWriteType(int t){type=t;}void setValue(byte[] b){value=b.clone();}}
class BluetoothGattDescriptor{static byte[] ENABLE_NOTIFICATION_VALUE={1,0},DISABLE_NOTIFICATION_VALUE={0,0};BluetoothGattCharacteristic c;byte[] value;BluetoothGattDescriptor(BluetoothGattCharacteristic c){this.c=c;}BluetoothGattCharacteristic getCharacteristic(){return c;}void setValue(byte[]b){value=b.clone();}}
class BluetoothGatt{static final int GATT_SUCCESS=0;OwnerCheck f;int calls,desc,closed;byte[] last;BluetoothGattCharacteristic lastC;boolean notify=true,throwWrite;BluetoothGatt(OwnerCheck f){this.f=f;}boolean setCharacteristicNotification(BluetoothGattCharacteristic c,boolean e){return notify;}int writeDescriptor(BluetoothGattDescriptor d,byte[]b){desc++;return 0;}boolean writeDescriptor(BluetoothGattDescriptor d){desc++;return true;}int writeCharacteristic(BluetoothGattCharacteristic c,byte[]b,int t){OwnerCheck.ok(f.prefs.committed==((b[3]&255)|((b[4]&255)<<8)),"persist before TX");calls++;last=b.clone();lastC=c;if(throwWrite)throw new IllegalStateException();return 0;}boolean writeCharacteristic(BluetoothGattCharacteristic c){return writeCharacteristic(c,c.value,c.type)==0;}void disconnect(){}void close(){closed++;}}
class BluetoothGattCallback{void onDescriptorWrite(BluetoothGatt g,BluetoothGattDescriptor d,int r){}void onCharacteristicWrite(BluetoothGatt g,BluetoothGattCharacteristic c,int r){}}
public class OwnerCheck{
 static int checks;static FirmwareImage exact;static final UUID OTA_RX=UUID.fromString(FirmwareTransfer.NOTIFY_UUID);static void ok(boolean b,String s){checks++;if(!b)throw new AssertionError(s);}
 enum Step{NONE,HARDWARE,MTU,UART_ENABLE,BATTERY_WRITE,BATTERY_REPLY,UART_DISABLE,OTA_ENABLE,CONFIRM,OTA_FRAGMENT,OWNER_ENABLE,OWNER_STATUS,OWNER_DISABLE}
 boolean lastOwnerProbeKnown;int lastOwnerProbeRole=-1,lastOwnerProbeSecurity=-1,lastOwnerProbeFlags=-1,lastOwnerProbeCore=-1,lastOwnerProbeToken=-1;long lastOwnerProbeSession=-1;
 Step step=Step.CONFIRM;Handler handler=new Handler();HidTransfer ownerProbe;BluetoothGatt ownerProbeGatt;FirmwareImage ownerProbeImage;long ownerProbeSession=-1,sessionId=7;Runnable ownerProbeAccepted,operationTimeout,acceptedWrite;
 boolean destroyed,servicesVerified=true,otaSubscribed=true,exclusiveConnection=true,preparing,batteryAccepted,batteryReceived,normal=true,badCandidate;int battery=-1,attPayload=20,aborted,starts;long batteryAt=-1,now=1000;String address="30:31:47:33:13:04",hardware="RT11C_V1.0",firmware="RT11C_1.04.11_261130",message="";
 String linkHint(){return exclusiveConnection?"":" · Android Bluetooth is holding the ring as an input device — open its settings and Unpair it, then tap Check ring again";}
 FirmwareImage image=exact;BluetoothGatt gatt=new BluetoothGatt(this);BluetoothGattCharacteristic uartTx=new BluetoothGattCharacteristic(Protocol.WRITE,17),uartRx=new BluetoothGattCharacteristic(Protocol.NOTIFY,18),otaTx=new BluetoothGattCharacteristic(UUID.fromString(FirmwareTransfer.WRITE_UUID),40),otaRx=new BluetoothGattCharacteristic(UUID.fromString(FirmwareTransfer.NOTIFY_UUID),41);BluetoothGattDescriptor ud=new BluetoothGattDescriptor(uartRx),od=new BluetoothGattDescriptor(otaRx);Prefs prefs=new Prefs();static int MODE_PRIVATE=0;
 int writeCallbackResult=-1,writeCallbackInstanceId=-1;long writeCallbackSessionId=-1,writeCallbackOtaAttemptId=-1,otaAttemptSessionId=-1,otaAttemptId;String writeCallbackStep="",writeCallbackUuid="";boolean writeCallbackOtaTxMatch,writeCallbackPendingOta;
 static class Prefs implements android.content.SharedPreferences{int committed=40;boolean fail;public int getInt(String k,int d){return committed;}public Editor edit(){return new Editor(){int next;public Editor putInt(String k,int v){ok(k.equals("hid_token_high_water"),"shared key");next=v;return this;}public boolean commit(){if(fail)return false;committed=next;return true;}};}}
 android.content.SharedPreferences getSharedPreferences(String n,int m){ok(n.equals("ringlab"),"shared store");return prefs;}
 FirmwareTransfer transfer=new FirmwareTransfer(new FirmwareTransfer.Port(){public void send(byte[]b,boolean r,Runnable a){starts++;ok((b[1]&255)==1,"first only BEGIN");}public void schedule(Runnable a,long n){handler.postDelayed(a,n);}public void cancel(Runnable a){handler.removeCallbacks(a);}public FirmwareTransfer.Preflight currentPreflight(){return new FirmwareTransfer.Preflight(address,hardware,firmware,battery,batteryAt,sessionId,attPayload,servicesVerified&&gatt!=null,otaSubscribed,normalStopped()&&exclusiveConnection);}public long nowMs(){return now;}public void changed(){}});
 boolean candidateReady(){return !badCandidate&&image==exact;}boolean normalStopped(){return normal;}void refresh(){}void exportState(){}Window getWindow(){return new Window();}void notificationDiagnostic(String e,BluetoothGatt g,BluetoothGattCharacteristic c,BluetoothGattDescriptor d,int r){}void notificationValueDiagnostic(String e,BluetoothGatt g,BluetoothGattCharacteristic c,byte[]v){}void observeOtaFragment(byte[]b){}void finishBattery(){}void confirmInstallation(){}BluetoothGattDescriptor cccd(BluetoothGattCharacteristic c){return c==uartRx?ud:od;}void abort(String s){aborted++;closeGatt();message=s;}
"""+methods+r"""
 BluetoothGattCallback cb=new BluetoothGattCallback(){"""+callbacks+r"""};
 static OwnerCheck fresh(){OwnerCheck f=new OwnerCheck();ok(f.transfer.attestExternalBenchPower(f.image,true),"attest");return f;}
 void begin(){beginOwnerProbe(image);ok(step==Step.OWNER_ENABLE&&gatt.desc==1&&gatt.calls==0&&starts==0,"enable before STATUS/OTA");}
 void enable(){cb.onDescriptorWrite(gatt,ud,0);handler.drain();ok(step==Step.OWNER_STATUS&&gatt.calls==1&&gatt.lastC==uartTx&&(gatt.last[2]&255)==0&&gatt.last.length==16&&starts==0,"exact query only");}
 byte[] reply(int role,int security,int flags){byte[] b=gatt.last.clone();b[1]=(byte)0xf4;b[5]=0;b[6]=b[7]=0;b[8]=0;b[9]=(byte)flags;b[10]=(byte)security;b[11]=(byte)role;b[12]=b[13]=b[14]=0;sum(b);return b;}
 static void sum(byte[]b){int n=0;for(int i=0;i<15;i++)n+=b[i]&255;b[15]=(byte)n;}
 void accepted(){cb.onCharacteristicWrite(gatt,uartTx,0);handler.drain();}
 void notifyReply(byte[]b){try{java.lang.reflect.Method m=cb.getClass().getDeclaredMethod("notification",BluetoothGatt.class,BluetoothGattCharacteristic.class,byte[].class);m.setAccessible(true);m.invoke(cb,gatt,uartRx,b);handler.drain();}catch(Exception e){throw new AssertionError(e);}}
 public static void main(String[]args)throws Exception{
 exact=FirmwareImage.parse(Files.readAllBytes(Paths.get(args[0])));
 OwnerCheck f=fresh();f.begin();try{f.beginOwnerProbe(f.image);throw new AssertionError();}catch(IllegalStateException good){checks++;}f.enable();ok(!f.ownerProbe.requestOwnerClaim()||f.gatt.calls==1,"query-only limited port"); // busy, no claim TX
 byte[] b=f.reply(1,4,33);f.notifyReply(b);ok(f.step==Step.OWNER_STATUS&&f.starts==0,"reply waits ATT");f.accepted();ok(f.step==Step.OWNER_DISABLE&&f.gatt.desc==2&&f.starts==0,"unsub ACK barrier");f.cb.onDescriptorWrite(f.gatt,f.ud,0);f.handler.drain();ok(f.starts==1&&f.ownerProbe==null&&!f.transfer.hasExternalBenchPowerAttestation(exact),"BEGIN consumes ticket after cleanup");
 for(int bad=0;bad<9;bad++){f=fresh();f.begin();f.enable();f.accepted();int role=bad==0?0:1,sec=bad==1?0:bad==2?3:4,flags=bad==3?1:bad==4?32:bad==5?37:bad==6?161:bad==7?97:33;b=f.reply(role,sec,flags);if(bad==8){b[5]=4;sum(b);}f.notifyReply(b);ok(f.starts==0&&f.aborted==1&&f.gatt==null&&!f.transfer.hasExternalBenchPowerAttestation(exact),"denied owner gate "+bad);}
 for(int sec:new int[]{4,5,7,8}){f=fresh();f.begin();f.enable();f.accepted();f.notifyReply(f.reply(1,sec,33));ok(f.step==Step.OWNER_DISABLE,"encrypted levels");}
 f=fresh();f.begin();f.enable();f.accepted();b=f.reply(1,4,33);b[8]=2;sum(b);f.notifyReply(b);ok(f.aborted==1&&f.starts==0&&f.lastOwnerProbeKnown&&f.lastOwnerProbeCore==2,"running rejected, observation retained");
 f=fresh();f.begin();f.enable();f.accepted();b=f.reply(1,4,33);b[15]^=1;f.notifyReply(b);ok(f.step==Step.OWNER_STATUS&&f.gatt.calls==1&&f.starts==0,"bad CRC never status accepted");f.abort("stop");ok(f.starts==0,"no retry after malformed");
 f=fresh();f.begin();f.enable();f.accepted();f.notifyReply(f.reply(1,4,33));ok(f.lastOwnerProbeKnown&&f.lastOwnerProbeRole==1&&f.lastOwnerProbeSecurity==4&&f.lastOwnerProbeFlags==33&&f.lastOwnerProbeSession==7&&f.lastOwnerProbeToken==41,"tagged matched observation");f.cb.onDescriptorWrite(f.gatt,f.ud,0);f.handler.drain();ok(f.lastOwnerProbeKnown&&f.lastOwnerProbeRole==1&&f.starts==1,"observation retained after engine start");
 f=fresh();f.prefs.fail=true;f.begin();BluetoothGatt old=f.gatt;f.cb.onDescriptorWrite(old,f.ud,0);f.handler.drain();ok(old.calls==0&&f.aborted>0&&f.starts==0,"persist fail zero TX");
 f=fresh();f.begin();f.enable();f.sessionId++;f.accepted();ok(f.aborted==1&&f.starts==0,"same object new session denied");
 f=fresh();f.begin();f.enable();f.accepted();b=f.reply(1,4,33);b[3]++;sum(b);f.notifyReply(b);ok(f.step==Step.OWNER_STATUS&&f.starts==0,"wrong token no terminal");for(Runnable timer:new ArrayList<>(f.handler.timers))timer.run();ok(f.aborted>0&&f.starts==0&&!f.transfer.hasExternalBenchPowerAttestation(exact),"timeout clears power");
 for(int bad=0;bad<8;bad++){f=fresh();f.begin();f.enable();f.accepted();f.notifyReply(f.reply(1,4,33));if(bad==0)f.sessionId++;if(bad==1)f.now=31001;if(bad==2)f.normal=false;if(bad==3)f.servicesVerified=false;if(bad==4)f.otaSubscribed=false;if(bad==5)f.exclusiveConnection=false;if(bad==6)f.badCandidate=true;if(bad==7)f.hardware="RT11CR_V1.0";f.cb.onDescriptorWrite(f.gatt,f.ud,0);f.handler.drain();ok(f.starts==0&&f.aborted>0&&!f.transfer.hasExternalBenchPowerAttestation(exact),"final recheck "+bad);}
 f=fresh();f.begin();f.enable();BluetoothGatt oldGatt=f.gatt;f.cb.onCharacteristicWrite(oldGatt,f.uartTx,133);f.handler.drain();ok(f.aborted==1&&f.starts==0&&f.ownerProbe==null,"write error cleanup");
 f=fresh();f.begin();f.cb.onDescriptorWrite(new BluetoothGatt(f),f.ud,0);f.handler.drain();ok(f.gatt.calls==0&&f.step==Step.OWNER_ENABLE,"stale GATT ignored");f.abort("cancel");ok(f.ownerProbe==null&&f.starts==0&&!f.transfer.hasExternalBenchPowerAttestation(exact),"cancel no replay");
 System.out.println("Actual same-GATT owner preflight PASS:"+checks+" assertions; persisted STATUS-only,ATT+reply ordering,encrypted owner/idle,cleanup ACK,session/identity/power rechecks,no retry/OTA on failure");
 }
}
"""
runs=[]
with tempfile.TemporaryDirectory(prefix='d18-owner-preflight-',dir='/tmp')as temp:
 t=Path(temp);j=t/'OwnerCheck.java';j.write_text(java);q=t/'android/content/SharedPreferences.java';q.parent.mkdir(parents=True);q.write_text('package android.content;public interface SharedPreferences{int getInt(String k,int d);Editor edit();interface Editor{Editor putInt(String k,int v);boolean commit();}}')
 for cmd in [['javac','--release','8','-d',str(t),str(j),str(q),*[str(S/n)for n in ['HidTransfer.java','HidScript.java','Protocol.java','FirmwareImage.java','FirmwareTransfer.java']]],['java','-cp',str(t),'com.bako.ringlab.OwnerCheck',str(A/'assets/firmware/trial/BENCH_ORIGINAL_CHARGER_BATTERY_ONLY_RT11C_1.04.12_261130.bin')]]:
  r=subprocess.run(cmd,capture_output=True,text=True,timeout=60);runs.append(dict(command=cmd,returncode=r.returncode,stdout=r.stdout,stderr=r.stderr));assert r.returncode==0,r.stdout+r.stderr
H=A.parents[1];(H/'checks').mkdir(exist_ok=True);(H/'checks/owner-preflight-checks.json').write_text(json.dumps(dict(passed=True,runs=runs,Activity_sha256=hashlib.sha256(src.encode()).hexdigest(),device_access=False),indent=2)+'\n');print(runs[-1]['stdout'].strip())
