"""Actual write submission/callback observation models; no hardware/SDK BLE execution."""
from pathlib import Path
import subprocess,tempfile,json
A=Path(__file__).resolve().parents[1];src=(A/'src/com/bako/ringlab/FirmwareActivity.java').read_text()
def method(signature):
 start=src.index(signature);end=src.index('{',start)+1;depth=1
 while depth:depth+=(src[end]=='{')-(src[end]=='}');end+=1
 return src[start:end]
callback=method('@Override public void onCharacteristicWrite(')
java=r'''import java.util.*;
class Build{static class VERSION{static int SDK_INT=33;}}
class BluetoothStatusCodes{static final int SUCCESS=0;}
class BluetoothGattCharacteristic{static final int WRITE_TYPE_DEFAULT=2,WRITE_TYPE_NO_RESPONSE=1;UUID uuid;int instance,writeType;byte[] value;boolean throwMetadata;BluetoothGattCharacteristic(String s,int n){uuid=UUID.fromString(s);instance=n;}UUID getUuid(){if(throwMetadata)throw new IllegalStateException();return uuid;}int getInstanceId(){return instance;}void setWriteType(int t){writeType=t;}void setValue(byte[] b){value=b.clone();}}
class BluetoothGatt{static final int GATT_SUCCESS=0;int calls,type,result;byte[] bytes;BluetoothGattCharacteristic characteristic;int writeCharacteristic(BluetoothGattCharacteristic c,byte[] b,int t){calls++;characteristic=c;bytes=b.clone();type=t;return result;}boolean writeCharacteristic(BluetoothGattCharacteristic c){calls++;characteristic=c;bytes=c.value.clone();type=c.writeType;return result==0;}}
class BluetoothGattCallback{void onCharacteristicWrite(BluetoothGatt g,BluetoothGattCharacteristic c,int r){}}
class Handler{ArrayDeque<Runnable>q=new ArrayDeque<>();void post(Runnable r){q.add(r);}void drain(){while(!q.isEmpty())q.remove().run();}}
public class WriteCheck{
 com.bako.ringlab.FirmwareTransfer transfer;String message="";void refresh(){}
 int writeCallbackResult=-1,writeCallbackInstanceId=-1,otaAttemptFragmentBytes=-1;long writeCallbackSessionId=-1,writeCallbackOtaAttemptId=-1,otaAttemptId,otaAttemptSessionId=-1,sessionId=7;String writeCallbackUuid="",writeCallbackStep="",otaAttemptFragmentHex="";boolean writeCallbackOtaTxMatch,writeCallbackPendingOta,destroyed,batteryAccepted,batteryReceived;int aborted,accepted,exports,finished;boolean throwExport;
 Object ownerProbe;Runnable ownerProbeAccepted;boolean ownerProbeCurrent(){return false;}
 enum Step{NONE,OTA_FRAGMENT,BATTERY_WRITE,BATTERY_REPLY,OWNER_STATUS}Step step=Step.NONE;Runnable acceptedWrite;Handler handler=new Handler();BluetoothGatt gatt=new BluetoothGatt();BluetoothGattCharacteristic otaTx=new BluetoothGattCharacteristic("de5bf72a-d711-4e47-af26-65e3012a5dc7",24),uartTx=new BluetoothGattCharacteristic("6e400002-b5a3-f393-e0a9-e50e24dcca9e",17);
 void notificationDiagnostic(String e,BluetoothGatt g,BluetoothGattCharacteristic c,Object d,int r){}void exportState(){exports++;if(throwExport)throw new IllegalStateException();}void abort(String s){aborted++;}void waitFor(Step s){step=s;}void finishBattery(){finished++;}
'''+method('private void observeOtaFragment(')+'\n'+method('private void write(')+r'''
 BluetoothGattCallback callback=new BluetoothGattCallback(){'''+callback+r'''};
 static int checks;static void ok(boolean b){checks++;if(!b)throw new AssertionError();}
 void prepare(){step=Step.OTA_FRAGMENT;acceptedWrite=()->accepted++;}
 public static void main(String[]args){
  WriteCheck f=new WriteCheck();ok(f.writeCallbackResult==-1&&f.writeCallbackSessionId==-1&&f.otaAttemptSessionId==-1&&f.otaAttemptFragmentHex.isEmpty());f.prepare();byte[] begin={(byte)0xbc,1,0,0,(byte)255,(byte)255};f.write(f.otaTx,begin,true);ok(f.gatt.calls==1&&Arrays.equals(f.gatt.bytes,begin)&&f.gatt.type==2&&f.otaAttemptFragmentHex.equals("bc010000ffff")&&f.otaAttemptFragmentBytes==6&&f.otaAttemptId==1&&f.otaAttemptSessionId==7);
  begin[0]=0;ok(f.otaAttemptFragmentHex.equals("bc010000ffff"));f.callback.onCharacteristicWrite(f.gatt,f.otaTx,3);f.handler.drain();ok(f.writeCallbackResult==3&&f.writeCallbackInstanceId==24&&f.writeCallbackUuid.equals(f.otaTx.getUuid().toString())&&f.writeCallbackStep.equals("OTA_FRAGMENT")&&f.writeCallbackSessionId==7&&f.writeCallbackOtaTxMatch&&f.writeCallbackPendingOta&&f.writeCallbackOtaAttemptId==1&&f.aborted==1&&f.accepted==0&&f.exports==1);
  f=new WriteCheck();f.callback.onCharacteristicWrite(f.gatt,f.uartTx,133);f.handler.drain();ok(f.writeCallbackResult==133&&f.writeCallbackInstanceId==17&&f.writeCallbackStep.equals("NONE")&&!f.writeCallbackOtaTxMatch&&!f.writeCallbackPendingOta&&f.writeCallbackOtaAttemptId==-1&&f.aborted==1);
  f=new WriteCheck();f.prepare();f.callback.onCharacteristicWrite(new BluetoothGatt(),f.otaTx,133);f.handler.drain();ok(f.writeCallbackResult==-1&&f.aborted==0&&f.exports==0);f.destroyed=true;f.callback.onCharacteristicWrite(f.gatt,f.otaTx,133);f.handler.drain();ok(f.writeCallbackResult==-1&&f.exports==0);
  f=new WriteCheck();f.prepare();f.write(f.otaTx,new byte[]{1,2},true);f.callback.onCharacteristicWrite(f.gatt,f.otaTx,0);f.handler.drain();ok(f.accepted==1&&f.aborted==0&&f.step==Step.NONE&&f.writeCallbackResult==0&&f.writeCallbackStep.equals("OTA_FRAGMENT"));
  f=new WriteCheck();f.step=Step.BATTERY_WRITE;f.callback.onCharacteristicWrite(f.gatt,f.uartTx,0);f.handler.drain();ok(f.batteryAccepted&&f.step==Step.BATTERY_REPLY&&!f.writeCallbackPendingOta&&f.finished==0);
  f=new WriteCheck();f.prepare();f.otaTx.throwMetadata=true;f.callback.onCharacteristicWrite(f.gatt,f.otaTx,133);f.handler.drain();ok(f.writeCallbackResult==133&&f.writeCallbackUuid.isEmpty()&&f.writeCallbackInstanceId==-1&&f.aborted==1);f=new WriteCheck();f.prepare();f.throwExport=true;f.callback.onCharacteristicWrite(f.gatt,f.otaTx,3);f.handler.drain();ok(f.aborted==1&&f.accepted==0);
  f=new WriteCheck();f.prepare();byte[] longBytes=new byte[21];Arrays.fill(longBytes,(byte)0xab);f.write(f.otaTx,longBytes,true);ok(f.otaAttemptFragmentHex.length()==40&&f.otaAttemptFragmentBytes==21&&f.gatt.bytes.length==21);String saved=f.otaAttemptFragmentHex;f.write(f.uartTx,new byte[]{3},true);ok(f.otaAttemptId==1&&f.otaAttemptFragmentHex.equals(saved)&&f.gatt.calls==2);
  f=new WriteCheck();f.prepare();f.gatt.result=201;try{f.write(f.otaTx,new byte[]{1},true);throw new AssertionError();}catch(IllegalStateException expected){}ok(f.gatt.calls==1&&f.otaAttemptFragmentHex.equals("01")&&f.otaAttemptFragmentBytes==1);
  Build.VERSION.SDK_INT=32;f=new WriteCheck();f.prepare();f.write(f.otaTx,new byte[]{9,8},true);ok(f.gatt.calls==1&&Arrays.equals(f.gatt.bytes,new byte[]{9,8})&&f.gatt.type==2&&f.otaAttemptFragmentHex.equals("0908"));
  System.out.println("Write callback evidence PASS:"+checks+" checks; ANYcurrentGatt rawstatus/metadata,filteredoldGatt,OTAonly<=20Bobserver,unchangedbytes/branches,errorisolation,API32/33");
 }}'''
runs=[]
with tempfile.TemporaryDirectory(prefix='d18-write-evidence-',dir='/tmp')as tmp:
 t=Path(tmp);j=t/'WriteCheck.java';j.write_text(java)
 for cmd in [['javac','--release','8','-d',str(t),str(A/'src/com/bako/ringlab/FirmwareImage.java'),str(A/'src/com/bako/ringlab/FirmwareTransfer.java'),str(j)],['java','-cp',str(t),'WriteCheck']]:
  r=subprocess.run(cmd,capture_output=True,text=True,timeout=30);runs.append(dict(command=cmd,returncode=r.returncode,stdout=r.stdout,stderr=r.stderr));assert r.returncode==0,r.stdout+r.stderr
H=A.parents[1];(H/'checks').mkdir(exist_ok=True);(H/'checks/write-evidence-checks.json').write_text(json.dumps(dict(passed=True,runs=runs,device_access=False),indent=2)+'\n');print(runs[-1]['stdout'].strip())
