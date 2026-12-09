"""Exact callback extraction under public API stubs, no BLE/device calls."""
from pathlib import Path
import tempfile,subprocess,json,hashlib
A=Path(__file__).resolve().parents[1];P=A/'src/com/bako/ringlab/FirmwareActivity.java';src=P.read_text();start=src.index('@Override public void onConnectionStateChange(');end=src.index('{',start)+1;depth=1
while depth:depth+=(src[end]=='{')-(src[end]=='}');end+=1
callback=src[start:end]
java=r'''import java.util.*;
class BluetoothProfile{static final int STATE_CONNECTED=2,STATE_DISCONNECTED=0;}
class BluetoothGatt{static final int GATT_SUCCESS=0;int discoveries;boolean accepted=true;boolean discoverServices(){discoveries++;return accepted;}}
class BluetoothGattCallback{public void onConnectionStateChange(BluetoothGatt g,int r,int s){}}
class Handler{ArrayDeque<Runnable>q=new ArrayDeque<>();void post(Runnable r){q.add(r);}void drain(){while(!q.isEmpty())q.remove().run();}}
class FirmwareTransfer{int disconnects,errors;long at=-1;void onDisconnected(long s){disconnects++;at=s;}void onTransportError(long s){errors++;at=s;}boolean flashStarted(){return false;}String status(){return "unchanged";}}
public class ConnectionCheck{
 int connectionResult=-1,connectionState=-1,lastDisconnectResult=-1,lastDisconnectState=-1;long connectionSessionId=-1,lastDisconnectSessionId=-1,sessionId=7;boolean destroyed;Handler handler=new Handler();BluetoothGatt gatt=new BluetoothGatt();FirmwareTransfer transfer=new FirmwareTransfer();String message="";int closes,aborts,refreshes;List<long[]>evidence=new ArrayList<>();
 boolean flashBusy(){return false;}boolean awaitingReadback(){return false;}
 void scheduleReadback(FirmwareTransfer candidate,long session){throw new AssertionError("normal disconnect cannot request readback");}
 void exportState(){evidence.add(new long[]{connectionResult,connectionState,connectionSessionId,lastDisconnectResult,lastDisconnectState,lastDisconnectSessionId,sessionId,closes});}void closeGatt(){closes++;gatt=null;sessionId++;}void abort(String s){aborts++;message=s;}void refresh(){refreshes++;}
 BluetoothGattCallback callback=new BluetoothGattCallback(){'''+callback+r'''};
 static int checks;static void ok(boolean x){checks++;if(!x)throw new AssertionError();}
 public static void main(String[]a){
  ConnectionCheck c=new ConnectionCheck();ok(c.connectionResult==-1&&c.connectionSessionId==-1&&c.lastDisconnectResult==-1);
  BluetoothGatt first=c.gatt;c.callback.onConnectionStateChange(first,133,0);ok(c.evidence.isEmpty());c.handler.drain();ok(c.connectionResult==133&&c.connectionState==0&&c.connectionSessionId==7&&c.lastDisconnectResult==133&&c.lastDisconnectSessionId==7);ok(c.closes==1&&c.sessionId==8&&c.transfer.disconnects==1&&c.transfer.at==7&&c.evidence.get(0)[7]==0);
  c.gatt=new BluetoothGatt();BluetoothGatt current=c.gatt;c.callback.onConnectionStateChange(current,0,2);c.handler.drain();ok(current.discoveries==1&&c.connectionResult==0&&c.connectionSessionId==8&&c.lastDisconnectResult==133&&c.lastDisconnectSessionId==7&&c.closes==1);
  int count=c.evidence.size();c.callback.onConnectionStateChange(first,257,0);c.handler.drain();ok(c.evidence.size()==count&&c.connectionResult==0&&c.lastDisconnectResult==133&&c.closes==1);
  c.destroyed=true;c.callback.onConnectionStateChange(current,133,0);c.handler.drain();ok(c.evidence.size()==count&&c.closes==1);
  c=new ConnectionCheck();c.gatt.accepted=false;first=c.gatt;c.callback.onConnectionStateChange(first,0,2);c.handler.drain();ok(c.aborts==1&&first.discoveries==1&&c.evidence.size()==1&&c.connectionResult==0);
  c=new ConnectionCheck();c.callback.onConnectionStateChange(c.gatt,0,1);c.handler.drain();ok(c.evidence.size()==1&&c.connectionState==1&&c.closes==0&&c.gatt.discoveries==0);
  c=new ConnectionCheck();c.callback.onConnectionStateChange(c.gatt,133,2);c.handler.drain();ok(c.connectionResult==133&&c.connectionState==2&&c.lastDisconnectResult==-1&&c.transfer.errors==1&&c.transfer.disconnects==0&&c.closes==1);
  c=new ConnectionCheck();first=c.gatt;c.callback.onConnectionStateChange(first,0,2);c.gatt=new BluetoothGatt();c.handler.drain();ok(c.evidence.isEmpty()&&first.discoveries==0&&c.gatt.discoveries==0);
  System.out.println("Connection callback evidence PASS:"+checks+" checks; currentGATTfilter/originalbranches/sessionbeforeclose/retaineddisconnect/unset/oldcallback/noextraBLE");
 }}'''
runs=[]
with tempfile.TemporaryDirectory(prefix='d18-connection-',dir='/tmp')as tmp:
 t=Path(tmp);j=t/'ConnectionCheck.java';j.write_text(java)
 for cmd in [['javac','--release','8','-d',str(t),str(j)],['java','-cp',str(t),'ConnectionCheck']]:
  r=subprocess.run(cmd,capture_output=True,text=True,timeout=30);runs.append(dict(command=cmd,returncode=r.returncode,stdout=r.stdout,stderr=r.stderr));assert r.returncode==0,r.stdout+r.stderr
H=A.parents[1];(H/'checks').mkdir(exist_ok=True);(H/'checks/connection-checks.json').write_text(json.dumps(dict(passed=True,runs=runs,source_sha256=hashlib.sha256(P.read_bytes()).hexdigest(),device_access=False),indent=2)+'\n');print(runs[-1]['stdout'].strip())
