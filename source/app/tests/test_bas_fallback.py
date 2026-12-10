#!/usr/bin/env python3
"""Actual service methods with a one-in-flight fake GATT; no APK or devices."""
from pathlib import Path
import subprocess,tempfile
ROOT=Path(__file__).resolve().parents[1];SRC=ROOT/'src/com/bako/ringlab';source=(SRC/'RingService.java').read_text()
def method(signature):
 start=source.index(signature);at=source.index('{',start)+1;depth=1
 while depth:depth+=(source[at]=='{')-(source[at]=='}');at+=1
 return source[start:at]
methods='\n'.join(method(s)for s in ['private void enqueue(','private void send(byte[] value, Runnable success)','private void send(byte[] value, Runnable success, boolean accessoryHandshake)','private void pump()','private void complete(','private void startBatteryPoll()','private boolean batteryOnlyFirmware()', 'private boolean voltageBatteryFirmware()','private boolean retryDeviceIdentity(', 'private boolean canReadBatteryValue(','private void readBasBattery()','private static int decodeBatteryMillivolts(','private void readBatteryValue(','private void closeLink()','private void fail(','private void connected()','private void readDone(','private static boolean hidFrame(','private static boolean rebootFrame(','private static int estimatedBatteryPercent(','public int getBattery()','public int getBatteryCharging()','public int getBatteryMillivolts()','public boolean isReady()','public boolean isHidAvailable()','public boolean isHidArmAvailable()','public boolean canControlHid()','public boolean normalControlsAvailable()'])
constants='\n'.join(x.replace('private static final','static final')for x in source.splitlines()if 'private static final String BAS_' in x or 'private static final UUID BAS_'in x or 'private static final String BENCH_CHARGER_DIAGNOSTIC =' in x)
assert 'getBattery()'not in(SRC/'FirmwareActivity.java').read_text()and 'basBattery'not in(SRC/'FirmwareActivity.java').read_text()and 'basBattery'not in(SRC/'FirmwareTransfer.java').read_text()
assert 'opTimeout = () -> fail("Ring stopped responding", true); handler.postDelayed(opTimeout, 8000);'in method('private void pump()')
assert 'basPollPending'not in source and 'readBasBattery'not in method('private void hidUpdated()')
main=(SRC/'MainActivity.java').read_text()
start=main.index('    static String batteryDetail(')
detail=main[start:main.index('    private void refresh()',start)]
assert 'deviceRow.addView(batteryInfo);' in main
assert 'batteryInfo.addView(battery);' in main and 'batteryInfo.addView(batteryDetail);' in main
assert 'batteryDetail.setVisibility(detail.isEmpty() ? View.GONE : View.VISIBLE);' in main
java=r'''
import com.bako.ringlab.Protocol;import java.util.*;import java.util.function.Consumer;
class Build{static class VERSION{static int SDK_INT=33;}}
class BluetoothStatusCodes{static final int SUCCESS=0;}
class BluetoothGattCharacteristic{
 static final int PROPERTY_READ=2,WRITE_TYPE_DEFAULT=2;UUID id;int properties=2;byte[]value;
 BluetoothGattCharacteristic(String s){id=UUID.fromString(s);}UUID getUuid(){return id;}int getProperties(){return properties;}
 void setWriteType(int n){}void setValue(byte[]b){value=b.clone();}
}
class BluetoothGattDescriptor{UUID id=UUID.randomUUID();UUID getUuid(){return id;}void setValue(byte[]b){}}
class BluetoothGattService{
 BluetoothGattCharacteristic level=new BluetoothGattCharacteristic("00002a19-0000-1000-8000-00805f9b34fb");
 BluetoothGattCharacteristic voltage=new BluetoothGattCharacteristic("95b97af5-5ace-4497-ae4e-edd3121b5410");
 boolean missing,voltageMissing;
 BluetoothGattCharacteristic getCharacteristic(UUID id){
  if(id.equals(Service.BAS_VOLTAGE))return voltageMissing?null:voltage;
  if(!id.equals(Service.BAS_LEVEL))throw new AssertionError("wrong characteristic");
  return missing?null:level;
 }
}
class BluetoothGatt{
 int refreshes, discoveries;boolean refreshAllowed=true;
 public boolean refresh(){refreshes++;return refreshAllowed;}boolean discoverServices(){discoveries++;return true;}
 static final int GATT_SUCCESS=0;BluetoothGattService service=new BluetoothGattService();boolean missing,lookupThrows,readThrows,accept=true,inFlight,closed;int reads,writes,disconnects;
 BluetoothGattService getService(UUID id){if(!id.equals(Service.BAS_SERVICE)&&!id.equals(Service.BAS_VOLTAGE_SERVICE))throw new AssertionError("wrong service");if(lookupThrows)throw new SecurityException();return missing?null:service;}
 boolean readCharacteristic(BluetoothGattCharacteristic c){if(inFlight)throw new AssertionError("overlapping ATT");if(readThrows)throw new SecurityException();if(!accept)return false;reads++;inFlight=true;return true;}
 int writeCharacteristic(BluetoothGattCharacteristic c,byte[]b,int type){if(inFlight)throw new AssertionError("overlapping ATT");writes++;inFlight=true;return 0;}
 boolean writeCharacteristic(BluetoothGattCharacteristic c){return writeCharacteristic(c,c.value,2)==0;}int writeDescriptor(BluetoothGattDescriptor d,byte[]b){throw new AssertionError();}boolean writeDescriptor(BluetoothGattDescriptor d){throw new AssertionError();}
 void end(){inFlight=false;}void disconnect(){disconnects++;inFlight=false;}void close(){closed=true;inFlight=false;}
}
class Handler{static class Task{Runnable r;long ms;Task(Runnable r,long ms){this.r=r;this.ms=ms;}}List<Task>tasks=new ArrayList<>();List<Runnable>posted=new ArrayList<>();boolean defer;
 void post(Runnable r){if(defer)posted.add(r);else r.run();}void flush(){List<Runnable>copy=new ArrayList<>(posted);posted.clear();for(Runnable r:copy)r.run();}
 void postDelayed(Runnable r,long ms){tasks.add(new Task(r,ms));}void removeCallbacks(Runnable r){tasks.removeIf(x->x.r==r);}void fire(Runnable r){removeCallbacks(r);r.run();}long count(long ms){return tasks.stream().filter(x->x.ms==ms).count();}}
class Hid{boolean busy,connected,known=true;int refreshes;boolean isBusy(){return busy;}void setConnected(boolean b){connected=b;busy=false;}void refresh(){refreshes++;}boolean isStatusKnown(){return known;}int getRole(){return 1;}int getSecurityLevel(){return 4;}boolean hasArmCapability(){return false;}}
class Service{
 static class Op{int kind;BluetoothGattCharacteristic characteristic;BluetoothGattDescriptor descriptor;byte[]value,hidRequest;Consumer<byte[]>success;boolean batteryRead,accessoryOwnerRequired,accessoryHandshake;}
 final ArrayDeque<Op>queue=new ArrayDeque<>();Op active;BluetoothGatt gatt=new BluetoothGatt();BluetoothGattCharacteristic write=new BluetoothGattCharacteristic("6e400002-b5a3-f393-e0a9-e50e24dcca9e"),notify;Handler handler=new Handler();Hid hid=new Hid();
 boolean identityRefreshAttempted,ready=true,disconnecting,hardwareVerified=true,hidTrafficPaused=true,hidHandoffRequested,handoff,basReadSuppressed,voltageReadSuppressed,voltageReconnectRetried,desired=true,accessoryOwner,ownerRecoveryPending,ownerClaimPending,systemHold;
 boolean manualLedActive,ledBlankActive,scrolling,paused,notificationStream,manualScroll,manualPaused;int battery=-1,batteryCharging=-1,basBattery=-1,batteryMillivolts=-1,capabilities,buttonEvents,retries,streamToken,ledToken,indicatorStyle,manualPosition,buttonMode,pendingButtonMode,changes,reconnects,stops,accessoryRequest=-1,accessoryNonce;long firstTap;
 String firmware="RT11C_1.04.12_261130",status="",deviceName="",lastEvent="",manualText="",requestedDisplay="";static final int STOP_FOREGROUND_REMOVE=1;
 Runnable opTimeout,connectTimeout,batteryPoll,singleTap,reconnect,buttonControlTimeout,disconnectTimeout,ownerClaimTimeout;
 boolean currentControlOp(Op op){return true;}boolean isHidHandoff(){return handoff;}boolean isAccessoryFirmware(){return Protocol.accessoryFirmware(firmware);}void requestAccessoryOwner(boolean claim){}void changed(){changes++;}void cancelNotificationBlink(){}
 boolean autoConnectEnabled(){return true;}boolean autoConnectPaused(){return false;}void stopForeground(int x){}void stopSelf(){stops++;}void finishDisconnect(){closeLink();}
 void beginConnect(){reconnects++;gatt=new BluetoothGatt();ready=hardwareVerified=true;}BluetoothGattCharacteristic find(UUID id){return null;}void read(BluetoothGattCharacteristic c,Consumer<byte[]>done){}String ascii(byte[]b){return "";}void startNormalControls(){throw new AssertionError("FW12 battery branch enabled controls");}
''' + constants + '\n' + methods + r'''
 boolean refreshIdentity(BluetoothGatt link){return retryDeviceIdentity(link);}
 void start(){startBatteryPoll();}void connect(){connected();}void close(){closeLink();}void bas(){readBasBattery();}
 void readReply(BluetoothGatt link,BluetoothGattCharacteristic c,int result,byte[]b){readDone(link,c,result,b);}
 void reply(byte[]b,int result){BluetoothGatt link=gatt;BluetoothGattCharacteristic c=active.characteristic;link.end();readDone(link,c,result,b);}
 void finishWrite(){gatt.end();complete(1,active.characteristic.getUuid(),0,null);}
 void write(){send(Protocol.frame(3),null);}void normalRead(){Op op=new Op();op.characteristic=gatt.service.level;enqueue(op);}
}
public class BasFallbackCheck{
 static int checks;static void check(boolean ok,String s){checks++;if(!ok)throw new AssertionError(s);}
 static Service s(){return new Service();}
 static Service v13(){Service a=s();a.firmware=Service.BAS_VOLTAGE_FIRMWARE;return a;}
 static byte[] mv(int n){return new byte[]{(byte)n,(byte)(n>>8)};}
''' + detail + r'''
 public static void main(String[]args){
  check(!Protocol.supportedDevice(Protocol.HARDWARE,"RT11C_1.04.12_261130")&&!Protocol.supportsHidArm("RT11C_1.04.12_261130"),"Protocol12 capability unchanged");
  for(String fw:new String[]{"RT11C_1.04.16_261130","RT11C_1.04.17_261130","RT11C_1.04.18_261130","RT11C_1.04.19_261130","RT11C_1.04.20_261130","RT11C_1.04.21_261130","RT11C_1.04.22_261130"}){
  Service diagnostic=s();diagnostic.firmware=fw;diagnostic.connect();
  check(diagnostic.hidTrafficPaused&&!diagnostic.hid.connected&&!diagnostic.isHidAvailable()&&!diagnostic.normalControlsAvailable(),"diagnostic is battery-only");
  diagnostic.reply(new byte[]{0},0);diagnostic.reply(mv(2922),0);
  check(diagnostic.getBattery()==0&&diagnostic.getBatteryMillivolts()==2922&&diagnostic.getBatteryCharging()==-1&&diagnostic.gatt.writes==0,"diagnostic uses two read-only characteristics");
  }
  Service policy=s();policy.firmware=Service.BAS_POLICY_DIAGNOSTIC;policy.connect();
  check(policy.hidTrafficPaused&&!policy.hid.connected&&!policy.isHidAvailable()&&!policy.normalControlsAvailable()&&!policy.canControlHid(),"FW23 battery-only authority");
  check(policy.gatt.reads==1&&policy.gatt.writes==0&&policy.queue.size()==2,"FW23 queues percent then voltage then one charge query");
  check(Arrays.equals(policy.queue.getLast().value,Protocol.frame(3)),"FW23 adds only the exact zero-argument charge query");
  policy.reply(new byte[]{31},0);policy.reply(mv(3590),0);
  check(policy.gatt.reads==2&&policy.gatt.writes==1&&Arrays.equals(policy.active.value,Protocol.frame(3)),"FW23 charge query is serialized after both actual reads");
  policy.finishWrite();policy.battery=30;policy.batteryCharging=1;
  check(policy.getBattery()==31&&policy.getBatteryMillivolts()==3590&&policy.getBatteryCharging()==1,"FW23 uses BAS percent and voltage plus independently valid joint charge state");
  policy.handler.fire(policy.batteryPoll);policy.reply(new byte[]{32},0);policy.reply(mv(3600),0);policy.finishWrite();
  check(policy.gatt.reads==4&&policy.gatt.writes==2&&policy.getBattery()==32&&policy.getBatteryMillivolts()==3600,"FW23 keeps BAS percent fresh after a joint response");
  check(policy.handler.count(5000)==1,"FW23 preserves the single five-second battery poll");
  for(int mode=0;mode<6;mode++){
   Service blocked=s();blocked.firmware=Service.BAS_POLICY_DIAGNOSTIC;
   if(mode==0)blocked.ready=false;if(mode==1)blocked.disconnecting=true;if(mode==2)blocked.hardwareVerified=false;if(mode==3)blocked.hid.busy=true;if(mode==4)blocked.hidHandoffRequested=true;if(mode==5)blocked.handoff=true;
   blocked.start();check(blocked.gatt.reads==0&&blocked.gatt.writes==0,"FW23 guard rejects battery reads and charge query together");
  }
  for(String fw:new String[]{Service.BAS_HOLD_DIAGNOSTIC,Service.BAS_POLICY_DIAGNOSTIC}){
   check(!Protocol.supportedDevice(Protocol.HARDWARE,fw)&&!Protocol.supportsHidArm(fw)&&!Protocol.controlsFirmware(fw)&&!Protocol.textFirmware(fw),"new diagnostic is absent from all normal protocol capability allowlists");
   for(String bad:new String[]{fw+" ",fw+"x",fw.replace("261130","261129")}){Service closed=s();closed.firmware=bad;closed.bas();check(closed.gatt.reads==0&&closed.gatt.writes==0&&!closed.isHidAvailable(),"new diagnostic identity is exact, not prefix or alternate date");}
  }
  Service policy24=s();policy24.firmware=Service.BAS_POLICY24_DIAGNOSTIC;policy24.connect();
  check(policy24.hidTrafficPaused&&!policy24.hid.connected&&!policy24.isHidAvailable()&&!policy24.normalControlsAvailable()&&!policy24.canControlHid(),"FW24 remains battery-only");
  check(policy24.gatt.reads==1&&policy24.gatt.writes==0&&policy24.queue.size()==2&&Arrays.equals(policy24.queue.getLast().value,Protocol.frame(3)),"FW24 queues exactly BAS percent, mV and legacy charge query");
  policy24.reply(new byte[]{40},0);policy24.reply(mv(3700),0);policy24.finishWrite();policy24.battery=39;policy24.batteryCharging=1;
  policy24.handler.fire(policy24.batteryPoll);policy24.reply(new byte[]{41},0);policy24.reply(mv(3710),0);policy24.finishWrite();
  check(policy24.getBattery()==41&&policy24.getBatteryMillivolts()==3710&&policy24.getBatteryCharging()==1&&policy24.gatt.reads==4&&policy24.gatt.writes==2,"FW24 retains fresh BAS percent after charge response and serialized polls");
  for(int mode=0;mode<6;mode++){
   Service blocked=s();blocked.firmware=Service.BAS_POLICY24_DIAGNOSTIC;
   if(mode==0)blocked.ready=false;if(mode==1)blocked.disconnecting=true;if(mode==2)blocked.hardwareVerified=false;if(mode==3)blocked.hid.busy=true;if(mode==4)blocked.hidHandoffRequested=true;if(mode==5)blocked.handoff=true;
   blocked.start();check(blocked.gatt.reads==0&&blocked.gatt.writes==0,"FW24 preserves hardware/session/HID/handoff guards");
  }
  check(!Protocol.supportedDevice(Protocol.HARDWARE,Service.BAS_POLICY24_DIAGNOSTIC)&&!Protocol.supportsHidArm(Service.BAS_POLICY24_DIAGNOSTIC)&&!Protocol.controlsFirmware(Service.BAS_POLICY24_DIAGNOSTIC)&&!Protocol.textFirmware(Service.BAS_POLICY24_DIAGNOSTIC),"FW24 absent from every full-control capability allowlist");
  for(String bad:new String[]{Service.BAS_POLICY24_DIAGNOSTIC+" ",Service.BAS_POLICY24_DIAGNOSTIC+"x","RT11C_1.04.24_261129"}){Service closed=s();closed.firmware=bad;closed.bas();check(closed.gatt.reads==0&&closed.gatt.writes==0&&!closed.isHidAvailable(),"FW24 exact identity rejects prefix/date/whitespace");}
  Service stale=s();check(!stale.refreshIdentity(new BluetoothGatt())&&stale.refreshIdentity(stale.gatt)&&!stale.refreshIdentity(stale.gatt)&&stale.gatt.refreshes==1&&stale.gatt.discoveries==1,"only one cache refresh on current link");
  Service denied=s();denied.gatt.refreshAllowed=false;check(!denied.refreshIdentity(denied.gatt)&&denied.gatt.discoveries==0,"API failure keeps the identity gate closed");
  Service v=s();check(!v.isHidAvailable()&&!v.isHidArmAvailable()&&!v.canControlHid(),"battery version enables no script/ARM authority");v.connect();check(v.ready&&v.hidTrafficPaused&&!v.hid.connected&&v.hid.refreshes==0&&!v.normalControlsAvailable(),"FW12 connection remains battery-only");check(v.gatt.reads==1&&v.gatt.writes==0,"battery-only version polls BAS directly");v.reply(new byte[]{(byte)255},0);check(v.getBattery()==-1&&v.batteryCharging==-1,"early ADC window stays unavailable");v.handler.fire(v.batteryPoll);v.reply(new byte[]{48},0);check(v.getBattery()==48&&v.battery==-1&&v.getBatteryCharging()==-1,"next status poll retries BAS with no charging inference");check(v.handler.count(60000)==1,"same periodic timer only");
  for(String stock:new String[]{"RT11C_1.00.12_250610","RT11C_1.00.17_251215"}){
   Service unit=s();unit.firmware=stock;unit.connect();
   check(unit.ready&&unit.gatt.reads==1&&unit.gatt.writes==0&&!unit.normalControlsAvailable()&&!unit.isHidAvailable(),"saved stock ring starts with a battery read only");
  }
  for(int n:new int[]{0,100}){Service a=s();a.bas();check(a.gatt.reads==1&&a.active.batteryRead,"queued read actual");a.reply(new byte[]{(byte)n},0);check(a.getBattery()==n&&a.battery==-1&&a.batteryCharging==-1,"valid BAS percent incl00");}
  for(byte[]b:new byte[][]{null,new byte[0],new byte[]{1,2},new byte[]{101},new byte[]{(byte)255}}){Service a=s();a.basBattery=77;a.bas();a.reply(b,0);check(a.getBattery()==-1&&a.ready&&!a.gatt.closed&&!a.basReadSuppressed,"invalid BAS clears stale without link failure");}
  for(int error:new int[]{5,15,133}){Service a=s();a.basBattery=77;a.bas();a.write();a.reply(new byte[]{99},error);check(a.ready&&!a.gatt.closed&&a.basBattery==-1&&!a.basReadSuppressed&&a.gatt.writes==1,"ATT/auth failure nonfatal and next queue op serialized");a.finishWrite();}
  for(int mode=0;mode<2;mode++){Service a=s();a.basBattery=77;if(mode==0)a.gatt.accept=false;else a.gatt.readThrows=true;a.bas();check(a.ready&&a.active==null&&a.basBattery==-1&&!a.basReadSuppressed&&!a.gatt.closed,"synchronous optional refusal nonfatal");}
  for(int mode=0;mode<4;mode++){Service a=s();a.basBattery=77;if(mode==0)a.gatt.missing=true;if(mode==1)a.gatt.service.missing=true;if(mode==2)a.gatt.service.level.properties=0;if(mode==3)a.gatt.lookupThrows=true;a.bas();check(a.basBattery==-1&&a.gatt.reads==0&&a.ready,"missing/not-readable/lookup refusal clears stale");}
  for(String fw:new String[]{"RT11C_1.04.11_261130","RT11C_1.04.12_261129","RT11C_1.04.13_261129","",null}){Service a=s();a.firmware=fw;a.bas();check(a.gatt.reads==0&&a.active==null,"only exact12 BAS");}
  for(int mode=0;mode<6;mode++){Service a=s();if(mode==0)a.ready=false;if(mode==1)a.disconnecting=true;if(mode==2)a.hardwareVerified=false;if(mode==3)a.hid.busy=true;if(mode==4)a.hidHandoffRequested=true;if(mode==5)a.handoff=true;a.bas();check(a.gatt.reads==0,"context/HIDbusy/handoff defers optional BAS");}
  Service a=s();a.battery=71;a.batteryCharging=1;a.bas();check(a.gatt.reads==0&&a.getBattery()==71&&a.getBatteryCharging()==1,"joint result preferred");a=s();a.bas();a.battery=71;a.batteryCharging=0;a.reply(new byte[]{22},0);check(a.getBattery()==71&&a.getBatteryCharging()==0&&a.basBattery==-1,"late BAS cannot replace joint status");
  a=s();a.basBattery=30;a.batteryCharging=1;check(a.getBattery()==30&&a.getBatteryCharging()==-1,"BAS cannot expose stale joint charging bit");
  a=s();a.write();a.bas();check(a.gatt.reads==0&&a.queue.size()==1,"BAS waits behind activeATT");a.finishWrite();check(a.gatt.reads==1,"BAS starts only after callback");a.reply(new byte[]{42},0);
  a=s();a.bas();BluetoothGattCharacteristic impostor=new BluetoothGattCharacteristic(Service.BAS_LEVEL.toString());a.readReply(a.gatt,impostor,0,new byte[]{88});check(a.active!=null&&a.basBattery==-1,"sameUUID wrong instance ignored");a.reply(new byte[]{44},0);
  a=s();a.handler.defer=true;a.bas();byte[]value={45};a.gatt.end();a.readReply(a.gatt,a.active.characteristic,0,value);value[0]=99;a.handler.flush();check(a.getBattery()==45,"callback value cloned before dispatch");
  a=s();a.handler.defer=true;a.bas();BluetoothGatt old=a.gatt;old.end();a.readReply(old,a.active.characteristic,0,new byte[]{80});a.close();a.gatt=new BluetoothGatt();a.ready=a.hardwareVerified=true;a.handler.flush();check(a.getBattery()==-1&&a.getBatteryCharging()==-1,"late previousGatt cannot restore percent after reconnect");
  a=s();a.basBattery=55;a.bas();a.write();BluetoothGatt timed=a.gatt;Runnable deadline=a.opTimeout;a.handler.fire(deadline);check(timed.closed&&a.active==null&&a.queue.isEmpty()&&a.basBattery==-1&&a.basReadSuppressed,"normal8s recovery clears queue and suppresses optional culprit");a.handler.fire(a.reconnect);a.start();check(a.gatt.reads==0&&a.gatt.writes==0&&a.ready,"auto-reconnect cannot BAS-loop");
  a=s();a.normalRead();a.reply(null,5);check(!a.ready&&a.gatt==null,"mandatory read failure still normal recovery");
  a=s();a.start();Runnable first=a.batteryPoll;a.start();int writes=a.gatt.writes;a.handler.fire(first);check(a.gatt.writes==writes&&a.handler.count(60000)==1,"stale replaced poll cannot reschedule");a.close();a.handler.fire(a.batteryPoll);check(a.gatt==null&&a.handler.count(60000)==0,"closed link poll cannot restart");
  a=s();a.hid.busy=true;a.start();check(a.gatt.writes==0&&a.gatt.reads==0,"busy skips poll safely");a.hid.busy=false;a.handler.fire(a.batteryPoll);check(a.gatt.reads==1,"next existing poll retries after busy");
  a=s();a.firmware="RT11C_1.04.11_261130";a.start();check(a.gatt.writes==1&&a.gatt.reads==0&&Arrays.equals(a.active.value,Protocol.frame(3)),"legacy cmd3 joint poll unchanged");
  a=v13();a.connect();check(a.ready&&!a.isHidAvailable()&&!a.isHidArmAvailable()&&!a.normalControlsAvailable(),"FW13 grants only telemetry");check(a.gatt.reads==1&&a.queue.size()==1&&a.handler.count(5000)==1,"BAS and voltage share serialized five second poll");
  a.handler.fire(a.batteryPoll);check(a.gatt.reads==1&&a.queue.size()==1,"slow ATT poll never duplicates either read");
  a.reply(new byte[]{73},0);check(a.gatt.reads==2&&a.active.characteristic==a.gatt.service.voltage&&a.getBattery()==73,"voltage starts after BAS");
  a.reply(mv(3916),0);check(a.getBatteryMillivolts()==3916&&a.getBatteryCharging()==-1,"little-endian calibrated millivolts remain separate from charge");
  for(byte[] payload:new byte[][]{null,new byte[]{1},new byte[]{1,2,3},mv(0),mv(2399),mv(4501),mv(65535)}){
   a=v13();a.batteryMillivolts=3916;a.bas();a.reply(new byte[]{73},0);a.reply(payload,0);
   check(a.ready&&a.getBattery()==73&&a.getBatteryMillivolts()==-1,"invalid voltage clears stale value only");
  }
  for(int n:new int[]{2400,4500}){a=v13();a.bas();a.reply(new byte[]{73},0);a.reply(mv(n),0);check(a.getBatteryMillivolts()==n,"accepted bounds");}
  a=v13();a.gatt.service.voltageMissing=true;a.batteryMillivolts=3916;a.bas();a.reply(new byte[]{73},0);check(a.ready&&a.getBattery()==73&&a.getBatteryMillivolts()==-1&&a.gatt.reads==1,"missing characteristic keeps percent");
  a=v13();a.bas();a.reply(new byte[]{73},0);a.reply(mv(3916),5);check(a.ready&&a.getBattery()==73&&a.getBatteryMillivolts()==-1,"voltage auth error nonfatal");
  a=v13();a.bas();a.reply(null,5);a.reply(mv(3916),0);check(a.getBattery()==-1&&a.getBatteryMillivolts()==3916,"%BAS decline does not erase valid voltage");
  a=v13();a.bas();a.reply(new byte[]{73},0);a.handler.fire(a.opTimeout);
  check(a.voltageReconnectRetried&&!a.voltageReadSuppressed&&!a.basReadSuppressed&&a.getBatteryMillivolts()==-1,"first timeout keeps one fresh-link voltage retry");
  a.handler.fire(a.reconnect);a.start();a.reply(new byte[]{72},0);check(a.gatt.reads==2&&a.getBattery()==72,"fresh link retries voltage after its percent read");
  a.reply(mv(2898),0);check(a.getBatteryMillivolts()==2898&&!a.voltageReconnectRetried,"valid fresh voltage reopens retry budget");
  a.handler.fire(a.batteryPoll);a.reply(new byte[]{72},0);a.handler.fire(a.opTimeout);
  a.handler.fire(a.reconnect);a.start();a.reply(new byte[]{72},0);a.handler.fire(a.opTimeout);
  check(a.voltageReadSuppressed&&!a.basReadSuppressed&&a.getBatteryMillivolts()==-1,"second failure suppresses only voltage");
  a.handler.fire(a.reconnect);a.start();a.reply(new byte[]{72},0);
  check(a.gatt.reads==1&&a.getBattery()==72&&a.ready,"permanent optional failure cannot cause a reconnect loop");
  a=v13();a.bas();a.reply(new byte[]{73},0);a.reply(mv(3916),0);a.close();check(a.getBatteryMillivolts()==-1,"disconnect clears voltage");
  Locale.setDefault(Locale.US);
  check(batteryDetail(-1,false).isEmpty()&&batteryDetail(-1,true).equals("External power"),"unknown voltage hidden; preserve known external power");
  check(batteryDetail(3916,false).equals("3.92 V")&&batteryDetail(3916,true).equals("3.92 V · Power"),"voltage layout text");
  Locale.setDefault(Locale.GERMANY);check(batteryDetail(3916,false).equals("3,92 V"),"localized decimal separator");
  System.out.println("BAS fallback PASS: "+checks+" actual-method assertions; serialized/current-session/optional-error/8s-recovery/no-script/OTA-separate; no devices");
 }
}
'''
with tempfile.TemporaryDirectory(prefix='ring-bas-fallback-')as temp:
 out=Path(temp);test=out/'BasFallbackCheck.java';test.write_text(java)
 subprocess.run(['javac','--release','8','-d',str(out),str(SRC/'Protocol.java'),str(test)],check=True,timeout=30)
 subprocess.run(['java','-cp',str(out),'BasFallbackCheck'],check=True,timeout=30)
