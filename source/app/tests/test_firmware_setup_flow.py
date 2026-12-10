#!/usr/bin/env python3
"""Exercise actual setup methods with deterministic timers and Bluetooth doubles."""
from pathlib import Path
import subprocess
import tempfile

ROOT=Path(__file__).resolve().parents[1]
source=(ROOT/'src/com/bako/ringlab/FirmwareActivity.java').read_text()
transfer=(ROOT/'src/com/bako/ringlab/FirmwareTransfer.java').read_text()

def extract(text,signature):
    start=text.index(signature)
    end=text.index('{',start)+1
    depth=1
    while depth:
        depth+=(text[end]=='{')-(text[end]=='}')
        end+=1
    return text[start:end]

methods='\n'.join(extract(source,signature) for signature in [
    'private boolean normalStopped()',
    'private boolean awaitingReadback()',
    'private void requestAccess(boolean scan)',
    'private boolean waitForNormalConnection(Runnable action)',
    'private void connectSelected(boolean forReadback)',
    'private boolean canSaveSelectedRing()',
    'private void saveSelectedRing()',
    'private void prepareInstallation()',
    'private FirmwareImage.Release installRelease()',
    'private void beginBattery()',
    'private FirmwareTransfer.Preflight preflight()',
    'private void waitFor(Step next)',
    'private void clearWait()',
    'private void closeGatt()',
    'public void onRequestPermissionsResult(int code,String[] permissions,int[] results)',
    'protected void onStop()',
])
preflight=extract(transfer,'public static final class Preflight')
java=r'''
import java.util.*;
import com.bako.ringlab.Protocol;
class Handler {
 static class Job {Runnable action;long at,order;Job(Runnable a,long t,long o){action=a;at=t;order=o;}}
 List<Job> jobs=new ArrayList<>();long now,sequence;int executions;
 void postDelayed(Runnable action,long delay){jobs.add(new Job(action,now+delay,sequence++));}
 void removeCallbacks(Runnable action){jobs.removeIf(job->job.action==action);}
 void advance(long until){
  if(until<now)throw new AssertionError("clock reversed");
  for(int count=0;count<1000;count++){
   Job next=null;
   for(Job job:jobs)if(job.at<=until&&(next==null||job.at<next.at||job.at==next.at&&job.order<next.order))next=job;
   if(next==null){now=until;return;}
   jobs.remove(next);now=next.at;executions++;next.action.run();
  }
  throw new AssertionError("unbounded timer loop");
 }
}
class Build {static class VERSION {static int SDK_INT=35;}}
class Manifest {static class permission {
 static final String BLUETOOTH_SCAN="SCAN",BLUETOOTH_CONNECT="CONNECT",ACCESS_FINE_LOCATION="LOCATION";
}}
class BluetoothProfile {static final int GATT=7,STATE_DISCONNECTED=0,STATE_CONNECTED=2;}
class BluetoothGatt {
 int disconnects,closes,mtuRequests;
 void disconnect(){disconnects++;}void close(){closes++;}boolean requestMtu(int mtu){mtuRequests++;return true;}
}
class BluetoothGattCharacteristic {
 static final int PROPERTY_WRITE_NO_RESPONSE=4;int getProperties(){return PROPERTY_WRITE_NO_RESPONSE;}
}
class BluetoothDevice {
 static final int TRANSPORT_LE=2;int connects;boolean returnNull;BluetoothGatt last;
 BluetoothGatt connectGatt(Object context,boolean auto,Object callback,int transport){
  if(auto||transport!=TRANSPORT_LE)throw new AssertionError("unexpected connection mode");
  connects++;last=returnNull?null:new BluetoothGatt();return last;
 }
}
class BluetoothAdapter {
 boolean enabled=true;String requestedAddress="";BluetoothDevice device=new BluetoothDevice();
 boolean isEnabled(){return enabled;}
 BluetoothDevice getRemoteDevice(String address){requestedAddress=address;return device;}
}
class BluetoothManager {
 int state=BluetoothProfile.STATE_DISCONNECTED;BluetoothAdapter adapter=new BluetoothAdapter();
 int getConnectionState(BluetoothDevice selected,int profile){if(profile!=BluetoothProfile.GATT)throw new AssertionError();return state;}
}
class RingService {static RingService running;boolean active;boolean hasActiveConnection(){return active;}}
class Prefs {
 String saved,key;
 Prefs edit(){return this;}
 Prefs putString(String name,String value){key=name;saved=value;return this;}
 void apply(){}
}
class FirmwareImage {
 static class Release {boolean dataWithoutResponse;int fragmentBytes=20;}
 Release release=new Release();Release releaseFor(String hardware,String firmware){return release;}
 Release experimentalReleaseFor(String address,String hardware,String firmware){return null;}
 boolean isExternalPowerBenchFor(String address,String hardware,String firmware){return false;} // This retained fixture models the regular battery-gated route.
}
class FirmwareTransfer {
 enum State {IDLE,WAITING_READBACK}
 State current=State.IDLE;State state(){return current;}
 void clearBenchPowerAttestation(){} // No bench token exists in this regular-route fixture.
'''+preflight+r'''
}
class Dialog {int dismissals;void dismiss(){dismissals++;}}
class BaseActivity {
 int superStops,superPermissionResults;
 public void onRequestPermissionsResult(int code,String[] permissions,int[] results){superPermissionResults++;}
 protected void onStop(){superStops++;}
}
public class FirmwareSetupFlowCheck extends BaseActivity {
 enum Step {NONE,HARDWARE,FIRMWARE,MTU,UART_ENABLE,OTA_ENABLE}
 static final int PERMISSIONS=71;
 static final int MODE_PRIVATE=0;
 static final String ADDR="12:34:56:78:9A:BC";
 Handler handler=new Handler();BluetoothManager manager=new BluetoothManager();Object callback=new Object();
 Prefs prefs=new Prefs();boolean finished,scanning;
 Runnable operationTimeout,acceptedWrite;BluetoothDevice selected;BluetoothGatt gatt;
 BluetoothGattCharacteristic otaTx=new BluetoothGattCharacteristic(),uartRx=new BluetoothGattCharacteristic(),otaRx=new BluetoothGattCharacteristic();
 FirmwareTransfer transfer;FirmwareImage image;Object target,reference;Dialog confirmation;
 String address=ADDR,hardware="",firmware="",message="";
 boolean destroyed,preparing,servicesVerified,otaSubscribed,exclusiveConnection,batteryAccepted,batteryReceived,readback,permissionScan;
 boolean granted=true,candidate,flash;
 int battery=-1,attPayload=20,refreshes,aborts,scans,stops,transfers,subscriptions,requestedCode;
 long sessionId,batteryAt=-1;Step step=Step.NONE;String[] requestedPermissions;
 FirmwareSetupFlowCheck(){RingService.running=null;}
 boolean permissions(){return granted;}boolean candidateReady(){return candidate;}boolean flashBusy(){return flash;}
 BluetoothAdapter adapter(){return manager.adapter;}
 <T>T getSystemService(Class<T> type){return type.cast(manager);}
 Prefs getSharedPreferences(String name,int mode){return prefs;}void finish(){finished=true;}
 void requestPermissions(String[] values,int code){requestedPermissions=values;requestedCode=code;}
 void clearOwnerProbe(){} void refresh(){refreshes++;}void stopScan(){stops++;}void startScan(){scans++;}
 void newTransfer(){transfers++;transfer=new FirmwareTransfer();}
 void problem(String reason){message=reason;refresh();}
 String linkHint(){return exclusiveConnection?"":" · Android Bluetooth is holding the ring as an input device — open its settings and Unpair it, then tap Check ring again";}
 void abort(String reason){aborts++;closeGatt();message=reason;refresh();}
 void subscribe(BluetoothGattCharacteristic characteristic,boolean enable){if(characteristic!=uartRx||!enable)throw new AssertionError();subscriptions++;}
 void activeService(){RingService.running=new RingService();RingService.running.active=true;}
 void approvedIdentity(){servicesVerified=true;hardware="RT11C_V1.0";firmware="stock";candidate=true;image=new FirmwareImage();}
'''+methods+r'''
 static int checks;
 static void check(boolean value,String why){checks++;if(!value)throw new AssertionError(why);}
 static void denied(Runnable operation){boolean failed=false;try{operation.run();}catch(IllegalStateException expected){failed=true;}check(failed,"exclusive preparation guard");}
 public static void main(String[] args){
  FirmwareSetupFlowCheck f=new FirmwareSetupFlowCheck();final int[] completed={0};
  check(!f.waitForNormalConnection(()->completed[0]++),"absent service does not block");
  RingService.running=new RingService();check(f.normalStopped(),"idle bound service is stopped");
  check(f.handler.jobs.isEmpty()&&completed[0]==0,"no timer or implicit action when already stopped");

  f=new FirmwareSetupFlowCheck();f.activeService();
  check(f.waitForNormalConnection(()->completed[0]++),"active service waits");
  check(f.message.contains("Finishing current connection")&&f.step==Step.HARDWARE&&f.handler.jobs.size()==2,"immediate feedback and bounded poll");
  f.handler.advance(199);check(completed[0]==0&&f.handler.executions==0,"poll waits 200ms");
  RingService.running.active=false;f.handler.advance(200);
  check(completed[0]==1&&f.step==Step.NONE&&f.operationTimeout==null&&f.handler.jobs.isEmpty(),"handoff resumes once and removes timeout");
  f.handler.advance(60000);check(completed[0]==1,"no duplicate continuation");

  f=new FirmwareSetupFlowCheck();f.activeService();f.waitForNormalConnection(()->completed[0]++);
  f.handler.advance(9999);check(f.aborts==0&&completed[0]==1,"no early timeout");
  f.handler.advance(10000);check(f.aborts==1&&f.step==Step.NONE&&f.operationTimeout==null,"ten second handoff timeout");
  f.handler.advance(60000);check(f.handler.jobs.isEmpty()&&f.aborts==1&&completed[0]==1&&f.handler.executions<=52,"poll stops after timeout");

  f=new FirmwareSetupFlowCheck();f.activeService();f.waitForNormalConnection(()->completed[0]++);
  f.handler.advance(150);f.onStop();f.handler.advance(20000);
  check(completed[0]==1&&f.aborts==0&&f.superStops==1&&f.handler.jobs.isEmpty(),"background cancels timeout and continuation");
  f=new FirmwareSetupFlowCheck();f.activeService();f.waitForNormalConnection(()->completed[0]++);f.destroyed=true;f.handler.advance(20000);
  check(completed[0]==1&&f.aborts==0&&f.handler.jobs.isEmpty(),"destroyed screen cannot resume");
  f=new FirmwareSetupFlowCheck();f.activeService();f.waitForNormalConnection(()->completed[0]++);f.sessionId++;f.handler.advance(20000);
  check(completed[0]==1&&f.aborts==0&&f.handler.jobs.isEmpty(),"stale session cannot resume");

  f=new FirmwareSetupFlowCheck();f.activeService();f.connectSelected(false);f.handler.advance(199);
  check(f.manager.adapter.device.connects==0,"no GATT before handoff");
  RingService.running.active=false;f.handler.advance(200);
  check(f.manager.adapter.device.connects==1&&f.transfers==1&&f.step==Step.HARDWARE,"check continues after handoff");
  check(f.manager.adapter.requestedAddress.equals(FirmwareSetupFlowCheck.ADDR)&&f.scans==0,"saved ring check needs no advertisement");
  check(f.hardware.isEmpty()&&f.firmware.isEmpty()&&!f.servicesVerified&&f.image==null,"label and address cannot supply identity or image approval");
  f=new FirmwareSetupFlowCheck();f.address="30:31:47:33:AA:BB";f.connectSelected(false);
  check(f.manager.adapter.requestedAddress.equals(f.address)&&!f.canSaveSelectedRing(),"saved replacement address is used and freshly checked");
  f.step=Step.NONE;f.hardware="RT11CR_V1.0";f.firmware="RT11C_1.00.12_250610";
  f.saveSelectedRing();check(f.prefs.saved==null&&!f.finished,"wrong model cannot replace saved ring");
  f.hardware=Protocol.HARDWARE;f.firmware="RT11C_1.04.28_261130";
  check(f.canSaveSelectedRing(),"verified supported custom firmware may become this phone's selected ring");
  f.firmware="RT11C_1.00.12_250610";
  f.saveSelectedRing();check(f.finished&&f.gatt==null&&f.address.equals(f.prefs.saved)&&Protocol.RING_ADDRESS_PREF.equals(f.prefs.key),"verified stock replacement persists before releasing Setup GATT");

  f=new FirmwareSetupFlowCheck();f.requestAccess(true);f.onRequestPermissionsResult(PERMISSIONS,new String[0],new int[0]);
  check(f.scans==1&&f.manager.adapter.device.connects==0&&f.superPermissionResults==1,"scan permission resumes scanning");
  check(Arrays.equals(f.requestedPermissions,new String[]{"SCAN","CONNECT"})&&f.requestedCode==PERMISSIONS,"Android Nearby devices request");
  f=new FirmwareSetupFlowCheck();f.granted=false;f.connectSelected(false);
  check(f.requestedCode==PERMISSIONS&&!f.permissionScan&&!f.readback&&f.manager.adapter.device.connects==0,"check requests permission without connecting");
  f.granted=true;f.onRequestPermissionsResult(PERMISSIONS,new String[0],new int[0]);
  check(f.scans==0&&f.manager.adapter.device.connects==1&&f.transfers==1&&!f.readback,"check permission resumes original check");
  f=new FirmwareSetupFlowCheck();f.transfer=new FirmwareTransfer();f.transfer.current=FirmwareTransfer.State.WAITING_READBACK;FirmwareTransfer prior=f.transfer;
  f.granted=false;f.connectSelected(true);check(f.readback&&f.requestedCode==PERMISSIONS,"readback intent survives permission request");
  f.granted=true;f.onRequestPermissionsResult(PERMISSIONS,new String[0],new int[0]);
  check(f.readback&&f.transfer==prior&&f.transfers==0&&f.manager.adapter.device.connects==1,"readback permission retains transfer");
  f.connectSelected(true);
  check(f.manager.adapter.device.connects==1,"manual tap cannot open a second readback GATT");
  f.onStop();check(f.gatt!=null&&f.transfer==prior,"background preserves active post-reboot verification");
  f=new FirmwareSetupFlowCheck();f.granted=false;f.requestAccess(false);f.onRequestPermissionsResult(PERMISSIONS,new String[0],new int[0]);
  check(f.manager.adapter.device.connects==0&&f.scans==0&&f.message.contains("permission is required"),"denial gives reason without continuing");
  f=new FirmwareSetupFlowCheck();f.requestAccess(true);f.onRequestPermissionsResult(999,new String[0],new int[0]);
  check(f.scans==0&&f.manager.adapter.device.connects==0,"unrelated permission callback ignored");
  Build.VERSION.SDK_INT=30;f.requestAccess(false);check(Arrays.equals(f.requestedPermissions,new String[]{"LOCATION"}),"legacy Android permission request");Build.VERSION.SDK_INT=35;

  f=new FirmwareSetupFlowCheck();f.manager.state=BluetoothProfile.STATE_CONNECTED;f.connectSelected(false);
  check(f.gatt!=null&&f.manager.adapter.device.connects==1&&!f.exclusiveConnection,"system HID link permits own read-only GATT client");
  f.approvedIdentity();f.otaSubscribed=true;FirmwareTransfer.Preflight shared=f.preflight();
  check(shared.servicesVerified&&shared.otaSubscribed&&!shared.normalTrafficStopped,"shared system GATT fails exclusive preflight");
  f.prepareInstallation();check(!f.preparing&&f.subscriptions==0&&f.message.contains("Android HID"),"shared link cannot prepare firmware even with approved image");
  final FirmwareSetupFlowCheck sharedFixture=f;denied(()->sharedFixture.beginBattery());
  f=new FirmwareSetupFlowCheck();f.connectSelected(false);f.approvedIdentity();f.otaSubscribed=true;
  check(f.exclusiveConnection&&f.preflight().normalTrafficStopped,"previously disconnected system permits exclusive preflight");
  f.activeService();check(!f.preflight().normalTrafficStopped,"active normal traffic invalidates exclusive preflight");RingService.running.active=false;
  f.prepareInstallation();check(f.preparing&&f.subscriptions==1&&f.step==Step.UART_ENABLE,"exclusive approved preparation continues to battery check");
  BluetoothGatt previous=f.gatt;f.closeGatt();
  check(!f.exclusiveConnection&&!f.preflight().normalTrafficStopped&&!f.servicesVerified&&previous.disconnects==1&&previous.closes==1,"closed connection loses exclusive authority");
  f=new FirmwareSetupFlowCheck();f.connectSelected(false);f.servicesVerified=true;f.prepareInstallation();
  check(!f.preparing&&f.subscriptions==0,"unapproved image remains blocked");
  f=new FirmwareSetupFlowCheck();f.manager.adapter.device.returnNull=true;f.connectSelected(false);
  check(f.step==Step.NONE&&f.operationTimeout==null&&!f.exclusiveConnection&&!f.message.isEmpty(),"failed GATT open resets busy and exclusive state");
  f=new FirmwareSetupFlowCheck();f.manager.adapter.enabled=false;f.connectSelected(false);
  check(f.manager.adapter.device.connects==0&&f.message.contains("Turn Bluetooth on"),"disabled Bluetooth gives immediate reason");
  System.out.println("Firmware setup flow PASS: "+checks+" checks; 200ms handoff, timeout/cancellation, permission continuations, saved-ring reads, shared HID identity and exclusive firmware preflight.");
 }
}
'''
with tempfile.TemporaryDirectory(prefix='pwnring-firmware-setup-',dir='/tmp') as directory:
    build=Path(directory)
    test=build/'FirmwareSetupFlowCheck.java'
    test.write_text(java)
    subprocess.run(['javac','--release','8','-d',str(build),str(ROOT/'src/com/bako/ringlab/Protocol.java'),str(test)],check=True,timeout=30)
    subprocess.run(['java','-cp',str(build),'FirmwareSetupFlowCheck'],check=True,timeout=30)
