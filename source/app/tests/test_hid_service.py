#!/usr/bin/env python3
"""Actual service queue and HID controller; one-shot text cannot execute a script."""
from pathlib import Path
import re,subprocess,tempfile
ROOT=Path(__file__).resolve().parents[1];SRC=ROOT/'src/com/bako/ringlab'
source=(SRC/'RingService.java').read_text()
def method(signature):
 start=source.index(signature);at=source.index('{',start)+1;depth=1
 while depth:depth+=(source[at]=='{')-(source[at]=='}');at+=1
 return source[start:at]
methods='\n'.join(method(s) for s in ('private void sendHid(','private boolean currentControlOp(','private void pump()','private void complete(','private static boolean hidFrame(','public boolean isReady()','public boolean isHidAvailable()','public boolean isHidArmAvailable()','public boolean canControlHid()','public boolean isHidPhoneBonded()','public boolean isOwnerClaimPending()','private boolean prepareHidOperation()','public void uploadHid(','public void cancelHid()','public void enterHid(','public void recoverOwnerAccess()','public void requestHidOwnerClaim()','private void clearOwnerClaim()','public String pairHidPhone()'))
assert 'PlacementController' not in source and 'placementRecognized' not in source
assert 'queue.clear(); active = null;' in method('private void closeLink()')
assert 'hid.setConnected(false)' in method('private void closeLink()')
assert 'op.hidRequest!=null||hidFrame(op.value)' in method('private void hidUpdated()')
java=r'''
import com.bako.ringlab.*;
import java.util.*;
import java.util.function.Consumer;
class Build {static class VERSION {static int SDK_INT=33;}}
class BluetoothStatusCodes {static final int SUCCESS=0;}
class BluetoothDevice {
 static final int BOND_NONE=10,BOND_BONDING=11,BOND_BONDED=12;
 int bondState=BOND_BONDED,bondCalls;boolean denied;boolean createBond(){bondCalls++;return true;}
 int getBondState(){if(denied)throw new SecurityException();return bondState;}
}
class BluetoothAdapter {boolean enabled=true;int lookups;BluetoothDevice device=new BluetoothDevice();boolean isEnabled(){return enabled;}BluetoothDevice getRemoteDevice(String address){lookups++;return device;}}
class BluetoothManager {BluetoothAdapter adapter=new BluetoothAdapter();BluetoothAdapter getAdapter(){return adapter;}}
class BluetoothGatt {static final int GATT_SUCCESS=0;}
class BluetoothGattCharacteristic {static final int WRITE_TYPE_DEFAULT=2;byte[] value;final UUID id=UUID.randomUUID();void setWriteType(int x){}void setValue(byte[] b){value=b.clone();}UUID getUuid(){return id;}}
class BluetoothGattDescriptor {final UUID id=UUID.randomUUID();void setValue(byte[] b){}UUID getUuid(){return id;}}
class Gatt {
 int reads,descriptors;boolean accepts=true;List<byte[]> writes=new ArrayList<>();
 boolean readCharacteristic(BluetoothGattCharacteristic c){reads++;return accepts;}
 int writeCharacteristic(BluetoothGattCharacteristic c,byte[] b,int type){if(accepts)writes.add(b.clone());return accepts?0:1;}
 boolean writeCharacteristic(BluetoothGattCharacteristic c){if(accepts)writes.add(c.value.clone());return accepts;}
 int writeDescriptor(BluetoothGattDescriptor d,byte[] b){descriptors++;return accepts?0:1;}
 boolean writeDescriptor(BluetoothGattDescriptor d){descriptors++;return accepts;}
}
class Prefs {boolean manualDisconnect;Prefs edit(){return this;}Prefs putBoolean(String key,boolean value){manualDisconnect=value;return this;}void apply(){}}
class Handler {void postDelayed(Runnable r,long delay){}void removeCallbacks(Runnable r){}}
class Service {
 static class Op {int kind;byte[] value,hidRequest;BluetoothGattCharacteristic characteristic;BluetoothGattDescriptor descriptor;Consumer<byte[]> success;boolean batteryRead,accessoryOwnerRequired,accessoryHandshake;}
 final ArrayDeque<Op> queue=new ArrayDeque<>();Op active;Gatt gatt=new Gatt();Handler handler=new Handler();Runnable opTimeout;
 BluetoothGattCharacteristic write=new BluetoothGattCharacteristic();
 boolean ready=true,disconnecting,hardwareVerified=true,hidTrafficPaused,hidHandoffRequested,accessoryOwner,ownerRecoveryPending,ownerClaimPending;int accessoryRequest=-1,accessoryNonce;
 Runnable ownerClaimTimeout;
 boolean nearbyAllowed=true,desired=true;BluetoothManager manager=new BluetoothManager();Prefs prefs=new Prefs();
 String selectedRingAddress(){return "XX:XX:XX:XX:XX:XX";}
 void closeLink(){ready=false;}
 boolean canConnect(){return nearbyAllowed;}
 <T>T getSystemService(Class<T> kind){return kind.cast(manager);}
 int pendingButtonMode=-1,pauses,failures,changes,offset,flags=HidTransfer.RAM|HidTransfer.OWNER_CLAIMED,role=1,security=4;
 String firmware=Protocol.R11C_HID_FIRMWARE,lastEvent="";
 HidTransfer hid=new HidTransfer(new HidTransfer.Port(){
  public void send(byte[] b,Runnable done){sendHid(b,done);}
  public void schedule(Runnable r,long delay){}public void cancel(Runnable r){}
  public boolean canQuery(){return isHidAvailable();}public boolean canControl(){return canControlHid();}
  public void changed(){changes++;}
 });
 boolean canReadBatteryValue(UUID id){return false;}
 boolean isAccessoryFirmware(){return Protocol.accessoryFirmware(firmware);}
 void fail(String reason,boolean retry){failures++;queue.clear();active=null;ready=false;hid.setConnected(false);}
 void changed(){changes++;}
 void pauseHidTraffic(){pauses++;hidTrafficPaused=true;queue.removeIf(op->op.kind==1&&!hidFrame(op.value));}
'''+methods+r'''
 void connect(){hid.setConnected(true);HidServiceCheck.check(hid.refresh(),"status starts");drain();gatt.writes.clear();}
 void hold(){active=new Op();}void run(){active=null;pump();}
 void raw(byte[] frame){Op op=new Op();op.kind=1;op.value=frame;op.characteristic=write;queue.add(op);}
 boolean prepare(){return prepareHidOperation();}
 void submit(byte[] frame){sendHid(frame,null);}
 void finish(){
  Op op=active;if(op==null)throw new AssertionError("no pending ATT");byte[] frame=op.value;
  complete(op.kind,op.kind==2?op.descriptor.getUuid():op.characteristic.getUuid(),0,null);
  if(frame==null||!hidFrame(frame))return;
  int operation=frame[2]&255;
  if(operation==HidTransfer.BEGIN)offset=0;
  if(operation==HidTransfer.DATA)offset+=(frame[7]&255);
  if(operation==HidTransfer.COMMIT)flags|=HidTransfer.VALID_PROFILE;
  if(operation==HidTransfer.ENTER)flags|=HidTransfer.HID_MODE;
  if(operation==HidTransfer.EXIT)flags&=~HidTransfer.HID_MODE;
  byte[] reply=Protocol.frame(0x72,0xf4,operation,frame[3]&255,frame[4]&255,0,offset&255,offset>>>8,operation==HidTransfer.CANCEL?4:0,flags,security,role);
  HidServiceCheck.check(hid.onFrame(reply),"correlated application ACK accepted");
 }
 void drain(){for(int i=0;active!=null||!queue.isEmpty();i++){if(i>200)throw new AssertionError("queue loop");if(active==null)pump();if(active!=null)finish();}}
}
public class HidServiceCheck {
 static int checks;static void check(boolean value,String why){checks++;if(!value)throw new AssertionError(why);}
 static boolean text(byte[] b){return Arrays.equals(b,Protocol.text("1337",0));}
 static byte[] frame(int op,int token){return Protocol.frame(0x72,0xf3,op,token&255,token>>>8);}
 static HidScript.Compiled script(){return HidScript.compile("ORBIT_KEYS",HidScript.LINUX,"STRING hello");}
 public static void main(String[]args){
  for(int sdk:new int[]{26,32,33,35}){
   Build.VERSION.SDK_INT=sdk;Service s=new Service();s.connect();s.hold();s.uploadHid(script());
   check(s.queue.size()==2&&s.gatt.writes.isEmpty(),"both writes wait behind existing ATT");
   byte[] begin=s.queue.getLast().value.clone();check((begin[2]&255)==HidTransfer.BEGIN,"validated BEGIN retained");
   check(text(s.queue.getFirst().value)&&Arrays.equals(s.queue.getFirst().hidRequest,begin),"indicator bound to exact BEGIN");
   s.run();check(s.gatt.writes.size()==1&&text(s.gatt.writes.get(0)),"one-shot1337 first");
   check(s.hid.isBusy()&&s.hid.getAcknowledgedBytes()==0,"indicator ATT is not profile ACK");
   s.finish();check(s.gatt.writes.size()==2&&Arrays.equals(s.gatt.writes.get(1),begin),"BEGIN follows indicator ATT");s.drain();
   int count=0;for(byte[] b:s.gatt.writes){if(text(b))count++;else check((b[2]&255)!=9&&(b[2]&255)!=HidTransfer.ENTER,"upload sends neither placement nor ENTER");}
   check(count==1&&s.hid.getCompletedOperation()==HidTransfer.COMMIT&&s.hid.getEnteredTarget()==0,"upload verifies without execution or continued-display guarantee");
   check(s.hid.enter(HidTransfer.SEPARATE_HOST),"explicit ENTER available");s.drain();check(s.hid.getEnteredTarget()==HidTransfer.SEPARATE_HOST,"handoff state retained");
   check(s.hid.cancelExecution(),"explicit CANCEL available");s.drain();check(s.hid.exitMode(),"explicit EXIT available");s.drain();
   s=new Service();s.connect();s.hold();s.uploadHid(script());s.cancelHid();s.run();s.drain();
   check(s.gatt.writes.size()==1&&(s.gatt.writes.get(0)[2]&255)==HidTransfer.CANCEL,"cancel drops queued indicator and BEGIN");
   s=new Service();s.connect();s.hold();s.uploadHid(script());s.hid.cancelExecution();s.run();s.drain();
   check(s.gatt.writes.size()==1&&(s.gatt.writes.get(0)[2]&255)==HidTransfer.CANCEL,"currency filter drops superseded pair");
   s=new Service();s.connect();s.hold();s.uploadHid(script());s.run();s.hid.cancelExecution();s.finish();s.drain();
   check(s.gatt.writes.size()==2&&text(s.gatt.writes.get(0))&&(s.gatt.writes.get(1)[2]&255)==HidTransfer.CANCEL,"submitted indicator cannot send stale BEGIN after cancel");
   s=new Service();s.connect();s.hold();s.uploadHid(script());s.hid.setConnected(false);s.run();check(s.gatt.writes.isEmpty()&&s.queue.isEmpty(),"disconnect invalidates queued pair");
   s=new Service();s.connect();s.hold();s.uploadHid(script());s.hardwareVerified=false;s.run();check(s.gatt.writes.isEmpty()&&s.queue.isEmpty(),"owner availability rechecked before send");
   s=new Service();s.connect();s.hold();s.uploadHid(script());s.hid.setConnected(false);s.hid.setConnected(true);s.run();check(s.gatt.writes.isEmpty(),"reconnect cannot revive pair");
   s=new Service();s.connect();s.hold();s.uploadHid(script());s.run();s.hardwareVerified=false;s.finish();check(s.gatt.writes.size()==1&&text(s.gatt.writes.get(0))&&s.queue.isEmpty(),"owner loss after indicator drops BEGIN");
   s=new Service();s.connect();s.hold();s.uploadHid(script());s.hid.setConnected(false);s.hid.setConnected(true);s.hid.refresh();s.run();s.drain();check(s.gatt.writes.size()==1&&(s.gatt.writes.get(0)[2]&255)==HidTransfer.STATUS,"new link status cannot admit old upload pair");
   s=new Service();s.connect();s.hold();s.uploadHid(script());s.run();s.gatt.accepts=false;s.finish();check(s.failures==1&&!s.hid.isBusy()&&s.queue.isEmpty(),"BEGIN transport failure stops upload");
   s=new Service();s.connect();s.gatt.accepts=false;s.uploadHid(script());check(s.failures==1&&!s.hid.isBusy()&&s.queue.isEmpty(),"indicator transport failure stops upload");
   for(int op:new int[]{0,1,2,3,4,5,6,8}){
    s=new Service();s.connect();s.hold();s.hid.refresh();byte[] current=s.queue.remove().value;
    s.raw(frame(op,999));s.raw(Protocol.text("HELLO"));s.raw(current);s.run();
    check(s.gatt.writes.size()==1&&Arrays.equals(s.gatt.writes.get(0),Protocol.text("HELLO")),"normal queue order after stale HID drop");
    s.finish();check(Arrays.equals(s.gatt.writes.get(1),current),"current STATUS admitted");s.drain();
   }
   s=new Service();s.connect();Service.Op read=new Service.Op();read.kind=0;read.characteristic=s.write;s.queue.add(read);s.run();check(s.gatt.reads==1&&s.active==read,"ATT read bypasses filter");s.finish();
   Service.Op descriptor=new Service.Op();descriptor.kind=2;descriptor.descriptor=new BluetoothGattDescriptor();s.queue.add(descriptor);s.run();check(s.gatt.descriptors==1&&s.active==descriptor,"CCCD write bypasses filter");s.finish();
  }
  Service s=new Service();s.connect();s.hold();for(int i=0;i<16;i++)s.raw(Protocol.text("OLD"));
  check(!s.hid.upload(script())&&!s.hid.isBusy()&&s.queue.size()==16&&s.gatt.writes.isEmpty(),"two slots required; no orphan indicator");
  s=new Service();s.connect();s.hold();for(int i=0;i<15;i++)s.raw(Protocol.text("OLD"));check(s.hid.upload(script())&&s.queue.size()==17,"exact two-slot capacity accepted");
  s=new Service();s.connect();s.hold();for(int i=0;i<17;i++)s.raw(Protocol.text("OLD"));check(!s.hid.refresh()&&!s.hid.isBusy()&&s.queue.size()==17,"single-slot bound retained");
  s=new Service();s.connect();boolean thrown=false;try{s.submit(frame(HidTransfer.BEGIN,999));}catch(IllegalStateException expected){thrown=true;}check(thrown&&s.queue.isEmpty()&&s.gatt.writes.isEmpty(),"uncorrelated BEGIN rejected");
  s=new Service();s.connect();s.write=null;check(!s.hid.upload(script())&&!s.hid.isBusy()&&s.queue.isEmpty(),"missing characteristic fails before pair creation");
  s=new Service();s.connect();s.gatt=null;check(!s.hid.upload(script())&&!s.hid.isBusy()&&s.queue.isEmpty(),"missing GATT fails before pair creation");
  s=new Service();s.firmware=Protocol.R11C_HID_FIRMWARE_02;s.connect();check(s.isHidAvailable()&&s.canControlHid(),"exact new firmware retains checked owner HID gate");s.uploadHid(script());s.drain();check((s.hid.getFlags()&HidTransfer.VALID_PROFILE)!=0,"new firmware profile upload follows existing controller");
  s=new Service();s.firmware=Protocol.R11C_HID_FIRMWARE_03;s.connect();check(s.isHidAvailable()&&s.canControlHid(),"exact .03 retains checked owner HID gate");s.uploadHid(script());s.drain();check((s.hid.getFlags()&HidTransfer.VALID_PROFILE)!=0,".03 profile upload follows existing controller");
  s=new Service();s.role=2;s.connect();s.uploadHid(script());check(s.gatt.writes.isEmpty()&&!s.hid.isBusy(),"nonowner sends neither text nor profile");
  s=new Service();s.security=3;s.connect();s.uploadHid(script());check(s.gatt.writes.isEmpty(),"unencrypted owner blocked");
  s=new Service();s.connect();for(String fw:new String[]{"RT11C_1.00.12_250610","RT11C_1.00.17_251215","RT11C_1.04.03_261128","RT11C_1.04.02_261129","unknown"}){s.firmware=fw;check(!s.canControlHid(),"wrong firmware blocked");}s.firmware="RT11CR_1.02.01_260424";check(s.isHidAvailable()&&s.canControlHid(),"legacy HID firmware remains supported");s.firmware="RT11C_1.04.28_261130";check(s.isHidAvailable()&&s.canControlHid(),"future custom firmware enters the checked HID path");
  s.firmware=Protocol.R11C_HID_FIRMWARE;s.hardwareVerified=false;check(!s.canControlHid(),"unverified hardware blocked");s.hardwareVerified=true;s.disconnecting=true;check(!s.canControlHid(),"disconnecting blocked");
  s=new Service();s.connect();s.hold();s.hid.refresh();check(!s.prepare()&&s.pauses==0,"busy HID retains priority");
  s=new Service();s.connect();s.pendingButtonMode=1;check(!s.prepare()&&s.pauses==0&&!s.lastEvent.isEmpty(),"settings guard retained");
  s=new Service();s.connect();s.uploadHid(null);check(s.gatt.writes.isEmpty()&&!s.hid.isBusy(),"invalid profile cannot create indicator");
  for(int bond:new int[]{BluetoothDevice.BOND_NONE,BluetoothDevice.BOND_BONDING}){
   s=new Service();s.connect();s.uploadHid(script());s.drain();s.gatt.writes.clear();s.manager.adapter.device.bondState=bond;
   int before=s.pauses;s.enterHid(HidTransfer.THIS_PHONE);
   check(!s.hid.isBusy()&&s.gatt.writes.isEmpty()&&s.queue.isEmpty(),"unbonded/bonding owner cannot send this-phone ENTER");
   check(s.pauses==before&&s.lastEvent.contains("Pair this phone"),"blocked ENTER leaves normal traffic intact with pairing guidance");
  }
  s=new Service();s.connect();s.uploadHid(script());s.drain();s.gatt.writes.clear();check(s.isHidPhoneBonded(),"public BONDED state accepted");
  s.enterHid(HidTransfer.THIS_PHONE);s.drain();check(s.hid.getEnteredTarget()==HidTransfer.THIS_PHONE,"bonded owner can enter this-phone mode");
  s=new Service();s.connect();s.uploadHid(script());s.drain();s.gatt.writes.clear();s.manager.adapter.device.bondState=BluetoothDevice.BOND_NONE;
  s.enterHid(HidTransfer.SEPARATE_HOST);s.drain();check(s.hid.getEnteredTarget()==HidTransfer.SEPARATE_HOST&&s.hidHandoffRequested,"separate-host ENTER remains independent of phone bond");
  s=new Service();s.nearbyAllowed=false;check(!s.isHidPhoneBonded()&&s.manager.adapter.lookups==0,"permission denial fails closed before querying bond");
  s=new Service();s.manager.adapter.enabled=false;check(!s.isHidPhoneBonded(),"Bluetooth off fails closed");
  s=new Service();s.manager.adapter=null;check(!s.isHidPhoneBonded(),"missing adapter fails closed");
  s=new Service();s.manager.adapter.device.denied=true;check(!s.isHidPhoneBonded(),"public bond query SecurityException fails closed");
  s=new Service();s.role=2;s.flags|=HidTransfer.VALID_PROFILE;s.connect();s.enterHid(HidTransfer.THIS_PHONE);check(s.gatt.writes.isEmpty(),"bond never replaces owner authorization");
  check(!UiGates.phone(true,false)&&UiGates.phone(true,true),"this-phone UI requires bond");
  check(UiGates.host(true)&&!UiGates.host(false),"separate-host UI retains existing enter gate");
  for(int bond:new int[]{BluetoothDevice.BOND_NONE,BluetoothDevice.BOND_BONDING}){
   s=new Service();s.role=0;s.flags=HidTransfer.RAM;s.connect();s.manager.adapter.device.bondState=bond;int before=s.pauses;
   s.requestHidOwnerClaim();check(s.gatt.writes.isEmpty()&&!s.hid.isBusy()&&s.pauses==before,"unbonded/bonding claim blocked before traffic pause");
   check(s.lastEvent.contains("Pair this phone in Android first"),"claim gives pair-first guidance");
  }
  s=new Service();s.role=0;s.flags=HidTransfer.RAM|HidTransfer.PAIR_WINDOW;s.connect();s.requestHidOwnerClaim();
  check(s.gatt.writes.size()==1&&(s.gatt.writes.get(0)[2]&255)==HidTransfer.OWNER_CLAIM,"bonded nonowner can request physical owner approval");s.drain();
  s=new Service();s.role=0;s.flags=HidTransfer.RAM;s.connect();s.requestHidOwnerClaim();
  check(s.gatt.writes.size()==1&&(s.gatt.writes.get(0)[2]&255)==HidTransfer.OWNER_CLAIM,"bonded phone can reclaim ownership after a ring reboot without a pairing window");
  s=new Service();s.role=0;s.flags=HidTransfer.RAM;s.connect();s.recoverOwnerAccess();
  check(s.gatt.writes.size()==1&&(s.gatt.writes.get(0)[2]&255)==HidTransfer.OWNER_CLAIM&&s.ownerClaimPending,"single recovery action requests one bonded owner claim");
  s=new Service();s.role=0;s.flags=HidTransfer.RAM;s.connect();s.manager.adapter.device.bondState=BluetoothDevice.BOND_NONE;s.recoverOwnerAccess();
  check(s.manager.adapter.device.bondCalls==1&&s.ownerRecoveryPending&&s.gatt.writes.isEmpty(),"single recovery action starts Android pairing and waits to continue");
  s.manager.adapter.device.bondState=BluetoothDevice.BOND_BONDED;s.recoverOwnerAccess();
  check(s.gatt.writes.size()==1&&(s.gatt.writes.get(0)[2]&255)==HidTransfer.OWNER_CLAIM,"bond completion continues directly to owner claim");
  s=new Service();s.connect();s.recoverOwnerAccess();check(s.gatt.writes.isEmpty()&&!s.ownerRecoveryPending&&s.lastEvent.contains("ready"),"existing owner is already complete");
  for(int role:new int[]{0,1}){
   s=new Service();s.role=role;s.connect();s.manager.adapter.device.bondState=BluetoothDevice.BOND_NONE;
   String guidance=s.pairHidPhone();check(guidance.contains("Approve Android")&&s.manager.adapter.device.bondCalls==1,"physical pairing window may replace a stale owner bond");
   check(s.desired&&!s.prefs.manualDisconnect,"invalid repair attempt preserves app connection preferences");
  }
  s=new Service();s.role=0;s.flags=HidTransfer.RAM;s.connect();s.manager.adapter.device.bondState=BluetoothDevice.BOND_NONE;
  check(s.pairHidPhone().contains("Approve Android")&&s.manager.adapter.device.bondCalls==1,"initial Android bonding remains available before owner approval");
  s=new Service();s.connect();check(s.pairHidPhone().startsWith("Already paired")&&s.manager.adapter.device.bondCalls==0,"existing Android bond is retained");
  s=new Service();s.connect();s.accessoryOwner=true;int[] accessorySuccess={0};Service.Op accessory=new Service.Op();accessory.kind=1;accessory.characteristic=s.write;accessory.value=Protocol.text("HELLO");accessory.accessoryOwnerRequired=true;accessory.success=ignored->{accessorySuccess[0]++;};s.queue.add(accessory);s.run();s.accessoryOwner=false;s.finish();
  check(accessorySuccess[0]==0&&s.active==null,"owner loss suppresses an active accessory success callback");
  System.out.println("HID service PASS: "+checks+" checks; actual controller/queue, four Android API branches, ordering/cancel/capacity/owner guards; no auto ENTER.");
 }
}
'''
activity=(SRC/'MainActivity.java').read_text()
assert 'button("Pair this phone"' not in activity
assert 'button("Request owner claim"' not in activity
assert 'button("Request owner access"' not in activity
assert 'ownerAction=button("Restore owner access",true)' in activity
assert '"2 · Pair & restore owner"' in activity
assert '"1 · Hold the ring button for 2 seconds (START on the test ring). Then tap below within 60 seconds."' in activity
assert 'ownerBusy||!ownerKnown' not in activity
assert '(owner?"Owner":ownerBusy?"Checking owner…":"Not owner")' in activity
assert '!ownerKnown?(service==null?"Connect to check owner access.":service.getLastEvent())' in activity
def gate(control):
 return re.search(r'enabled\('+control+r',([^;]+)\);',activity).group(1)
gates='class UiGates {\n'
gates+='static boolean phone(boolean enter,boolean phoneBonded){return '+gate('hidPhone')+';}\n'
gates+='static boolean host(boolean enter){return '+gate('hidHost')+';}\n}\n'
java=java.replace('public class HidServiceCheck {',gates+'public class HidServiceCheck {')
with tempfile.TemporaryDirectory(prefix='pwnring-hid-service-',dir='/tmp') as directory:
 build=Path(directory);test=build/'HidServiceCheck.java';test.write_text(java)
 subprocess.run(['javac','--release','8','-d',str(build),str(SRC/'Protocol.java'),str(SRC/'HidScript.java'),str(SRC/'HidTransfer.java'),str(test)],check=True,timeout=30)
 subprocess.run(['java','-cp',str(build),'HidServiceCheck'],check=True,timeout=30)
