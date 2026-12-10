#!/usr/bin/env python3
"""Run the actual battery/link methods: paused HID permits only the read-only query."""
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
source = (ROOT / 'src/com/bako/ringlab/RingService.java').read_text()
assert 'if(done.accessoryOwnerRequired&&!accessoryOwner){pump();return;}' in source

def method(signature):
    start = source.index(signature)
    at = source.index('{', start) + 1
    depth = 1
    while depth:
        depth += (source[at] == '{') - (source[at] == '}')
        at += 1
    return source[start:at]

methods = '\n'.join(method(s) for s in (
    'private void send(byte[] value, Runnable success)',
    'private void send(byte[] value, Runnable success, boolean accessoryHandshake)',
    'private void connected()', 'private void startBatteryPoll()',
    'private void startNormalControls()', 'private void onFrame(', 'private boolean batteryOnlyFirmware()', 'private boolean voltageBatteryFirmware()',
    'private void pauseHidTraffic()', 'private void closeLink()',
    'private static boolean hidFrame(', 'private static boolean rebootFrame(', 'private static int estimatedBatteryPercent(', 'public int getBattery()',
    'public int getBatteryCharging()', 'public int getBatteryMillivolts()', 'public boolean isReady()', 'public boolean isHidAvailable()',
    'public boolean isAccessoryFirmware()', 'public void requestAccessoryOwner(',
    'public boolean normalControlsAvailable()', 'public boolean supportsInternalLedMode(', 'public void setInternalLed('))
activity = (ROOT / 'src/com/bako/ringlab/MainActivity.java').read_text()
ui_start = activity.index('        int charge = ready ? service.getBattery() : -1;')
ui_detail = activity[activity.index('    static String batteryDetail('):activity.index('    private void refresh()')]
ui_end = activity.index('        batteryLow.setVisibility(', ui_start)
ui_method = activity[ui_start:ui_end]
java = r'''
import com.bako.ringlab.Protocol;
import java.util.*;
import java.util.function.Consumer;
class BluetoothGattCharacteristic {
 static final int PROPERTY_READ=2;
 int getProperties(){return PROPERTY_READ;}
}
class BluetoothGatt {boolean disconnected,closed;void disconnect(){disconnected=true;}void close(){closed=true;}}
class Handler {
 List<Runnable> pending=new ArrayList<>();
 long lastDelay;
 void postDelayed(Runnable r,long delay){if(delay!=60000&&delay!=5000)throw new AssertionError("poll interval");lastDelay=delay;pending.add(r);}
 void removeCallbacks(Runnable r){pending.removeIf(x->x==r);}
 void fire(Runnable r){pending.remove(r);r.run();}
}
class Hid {
 boolean busy,connected;int refreshes;
 boolean onFrame(byte[] b){return false;}boolean isBusy(){return busy;}boolean hasAccessoryControls(){return false;}
 void setConnected(boolean b){connected=b;}void refresh(){refreshes++;}
}
class NotificationBridge {static int syncs;static void syncIndicators(){syncs++;}}
class Service {
 static class Op {int kind;BluetoothGattCharacteristic characteristic;byte[] value;Consumer<byte[]> success;boolean accessoryOwnerRequired,accessoryHandshake;}
 ArrayDeque<Op> queue=new ArrayDeque<>();Op active;
 BluetoothGatt gatt=new BluetoothGatt();BluetoothGattCharacteristic write=new BluetoothGattCharacteristic(),notify;
 Handler handler=new Handler();Hid hid=new Hid();
 Runnable batteryPoll,singleTap,reconnect,buttonControlTimeout,disconnectTimeout,opTimeout,connectTimeout,ownerClaimTimeout;
 boolean ready=true,disconnecting,hidTrafficPaused=true,hidHandoffRequested,handoff,hardwareVerified=true,accessoryOwner,ownerRecoveryPending,ownerClaimPending;
 boolean displayFlipEnabled(){return false;}
 boolean manualLedActive,ledBlankActive,scrolling,paused,notificationStream,manualScroll,manualPaused;
 int basBattery=-1,batteryMillivolts=-1;String BAS_PERCENT_FIRMWARE="RT11C_1.04.12_261130",BAS_VOLTAGE_FIRMWARE="RT11C_1.04.13_261130",BENCH_CHARGER_DIAGNOSTIC="RT11C_1.04.15_261130",BAS_BUS_DIAGNOSTIC="RT11C_1.04.16_261130",BAS_ABORT_DIAGNOSTIC="RT11C_1.04.17_261130",BAS_INDEX_DIAGNOSTIC="RT11C_1.04.18_261130",BAS_PAD_DIAGNOSTIC="RT11C_1.04.19_261130",BAS_WAKE_DIAGNOSTIC="RT11C_1.04.20_261130",BAS_PRESTACK_DIAGNOSTIC="RT11C_1.04.21_261130",BAS_HOLD_DIAGNOSTIC="RT11C_1.04.22_261130",BAS_POLICY_DIAGNOSTIC="RT11C_1.04.23_261130",BAS_POLICY24_DIAGNOSTIC="RT11C_1.04.24_261130";
 int battery=-1,batteryCharging=-1,capabilities,buttonEvents,retries,changes,warnings,streamToken,ledToken,indicatorStyle,accessoryRequest=-1,accessoryNonce;
 int manualPosition,buttonMode=-1,pendingButtonMode=-1;long firstTap;
 String firmware=Protocol.R11C_HID_FIRMWARE_04,status="",deviceName="",lastEvent="",manualText="",requestedDisplay="";
 void readBasBattery(){}
 void enqueue(Op op){queue.add(op);}void changed(){changes++;}void checkBatteryWarning(){warnings++;}
 boolean isHidHandoff(){return handoff;}boolean canControlHid(){return false;}
 void refreshHid(){hid.refresh();}void requestHidOwnerClaim(){hid.refresh();}
 BluetoothGattCharacteristic find(UUID id){return null;}
 void read(BluetoothGattCharacteristic c,Consumer<byte[]> done){}
 String ascii(byte[] b){return "";}void cancelNotificationBlink(){}
 void syncButtonMode(){if(hidTrafficPaused||!accessoryOwner)throw new AssertionError("button control");}boolean hasExclusiveButtonControls(){return true;}
 boolean hasButtonControls(){return true;}boolean buttonLocked(){return false;}
 void finishDisconnect(){throw new AssertionError("legacy button release");}
 void fail(String s,boolean retry){throw new AssertionError(s);}void press(){throw new AssertionError("button action");}
 void button(String s){throw new AssertionError("button action");}
''' + methods + r'''
 void connect(){connected();}void sendFrame(byte[] b){send(b,null);}void receive(byte[] b){onFrame(b);}
 void start(){startBatteryPoll();}void pause(){pauseHidTraffic();}void close(){closeLink();}
}
class View {static final int VISIBLE=0,GONE=8;}
class TextView {
 String value,description;int visibility;
 void setText(String s){value=s;}void setTextColor(int c){}
 void setContentDescription(String s){description=s;}void setVisibility(int n){visibility=n;}
}
class Ui {
 Service service;TextView battery=new TextView(),batteryDetail=new TextView();static final int ACCENT=1,MUTED=2;
''' + ui_detail + r'''
 void refresh(){boolean ready=service!=null&&service.isReady();''' + ui_method + r'''}
}
public class BatteryServiceCheck {
 static int checks;static void check(boolean b,String s){checks++;if(!b)throw new AssertionError(s);}
 static void checksum(byte[] b){int sum=0;for(int i=0;i<15;i++)sum+=b[i]&255;b[15]=(byte)sum;}
 public static void main(String[] ignored){
  Service s=new Service();s.connect();
  check(s.ready&&s.hidTrafficPaused&&s.hid.refreshes==1,"native HID startup retained");
  check(s.queue.size()==1&&Arrays.equals(s.queue.peek().value,Protocol.frame(3)),"unclaimed HID link immediately requests battery only");
  check(s.handler.pending.size()==1,"one poll scheduled");
  s.queue.clear();s.sendFrame(Protocol.frame(3));check(s.queue.size()==1,"exact read-only query allowed while paused");
  for(int field=1;field<15;field++){
   byte[] modified=Protocol.frame(3);modified[field]=1;checksum(modified);s.sendFrame(modified);
   check(s.queue.size()==1,"nonzero reserved query field denied");
  }
  for(byte[] blocked:new byte[][]{Protocol.text("HELLO"),Protocol.buttonMode(0),Protocol.clockSync(12),Protocol.frame(0x72,0xf0,1),Protocol.frame(3,255)})s.sendFrame(blocked);
  check(s.queue.size()==1,"normal mutations remain blocked while paused");
  byte[] corrupt=Protocol.frame(3);corrupt[15]^=1;s.sendFrame(corrupt);s.sendFrame(null);
  check(s.queue.size()==1,"bad checksum/null query denied");
  s.receive(Protocol.frame(3,0,1));check(s.battery==0&&s.batteryCharging==1&&s.warnings==1,"zero percent is valid only from a checked reply");
  s.receive(Protocol.frame(3,100,0));check(s.battery==100&&s.batteryCharging==0,"100percent and charging0 accepted");
  s.receive(Protocol.frame(3,101,0));s.receive(Protocol.frame(3,20,2));s.receive(new byte[15]);
  corrupt=Protocol.frame(3,30,1);corrupt[15]^=1;s.receive(corrupt);
  check(s.battery==100&&s.batteryCharging==0&&s.warnings==2,"invalid range/charging/checksum/length cannot replace reading");
  s.receive(Protocol.frame(0x72,0xf0,1));check(s.capabilities==0,"paused normal control reply stays ignored");
  s.ready=false;s.receive(Protocol.frame(3,50,1));s.ready=true;s.disconnecting=true;s.receive(Protocol.frame(3,50,1));
  check(s.battery==100,"closed/closing link rejects battery replies");s.disconnecting=false;
  Runnable first=s.batteryPoll;s.pause();check(s.handler.pending.contains(first),"HID traffic pause retains read-only timer");
  check(s.queue.isEmpty(),"queued normal writes discarded on pause");
  s.handler.fire(first);check(s.queue.size()==1&&s.handler.pending.size()==1,"poll resumes exact query while paused");
  s.queue.clear();s.hid.busy=true;s.handler.fire(first);check(s.queue.isEmpty()&&s.handler.pending.size()==1,"busy HID transfer defers poll without losing timer");
  s.hid.busy=false;s.hidHandoffRequested=true;s.handler.fire(first);check(s.queue.isEmpty(),"pending ARM/handoff emits no battery query");
  s.hidHandoffRequested=false;s.handoff=true;s.handler.fire(first);check(s.queue.isEmpty(),"confirmed handoff emits no battery query");
  s.handoff=false;s.start();check(s.handler.pending.size()==1&&s.batteryPoll!=first,"poll restart replaces old timer");
  BluetoothGatt old=s.gatt;Runnable current=s.batteryPoll;s.close();
  check(s.battery==-1&&s.batteryCharging==-1&&s.getBattery()==-1&&s.getBatteryCharging()==-1,"disconnect clears stale reading before next link");
  check(!s.ready&&s.queue.isEmpty()&&s.gatt==null&&old.disconnected&&old.closed,"link/queue close preserved");
  check(!s.handler.pending.contains(current),"disconnect cancels poll");
  s.handler.fire(current);check(s.queue.isEmpty()&&s.handler.pending.isEmpty(),"late timer cannot transmit/reschedule on closed link");
  s.receive(Protocol.frame(3,88,1));check(s.battery==-1,"late reply cannot restore disconnected reading");
  s=new Service();s.ready=false;s.start();check(s.queue.isEmpty()&&s.handler.pending.isEmpty(),"no poll before ready");
  s=new Service();s.hidTrafficPaused=false;s.sendFrame(Protocol.text("HELLO"));check(s.queue.size()==1,"normal mode retains normal command behavior");
  for(String fw:new String[]{Protocol.R11C_HID_FIRMWARE,Protocol.R11C_HID_FIRMWARE_02,Protocol.R11C_HID_FIRMWARE_03,Protocol.R11C_HID_FIRMWARE_04}){
   s=new Service();s.firmware=fw;s.connect();check(s.queue.size()==1,"all supported HID versions request read-only battery");
  }
  s=new Service();s.firmware=s.BAS_POLICY_DIAGNOSTIC;s.basBattery=42;s.batteryMillivolts=3700;s.receive(Protocol.frame(3,41,1));
  check(s.getBattery()==42&&s.getBatteryCharging()==1&&s.getBatteryMillivolts()==3700,"FW23 valid charge response leaves BAS percentage and mV authoritative");
  s.receive(Protocol.frame(3,101,0));s.receive(Protocol.frame(3,41,2));
  check(s.getBatteryCharging()==1&&s.getBattery()==42,"FW23 rejects malformed legacy percentage/charge fields");
  s.close();check(s.getBattery()==-1&&s.getBatteryCharging()==-1&&s.getBatteryMillivolts()==-1,"FW23 disconnect clears all three measured fields");
  s=new Service();s.firmware=s.BAS_POLICY24_DIAGNOSTIC;s.basBattery=44;s.batteryMillivolts=3710;s.receive(Protocol.frame(3,43,1));
  check(s.getBattery()==44&&s.getBatteryCharging()==1&&s.getBatteryMillivolts()==3710,"FW24 uses the same checked charge reply and authoritative BAS readings");
  s=new Service();s.firmware="RT11C_1.04.25_261130";s.connect();
  check(s.ready&&!s.hidTrafficPaused&&s.hid.refreshes==0&&!s.accessoryOwner&&s.accessoryRequest==0,"FW25 starts the accessory owner-status path");
  check(s.queue.size()==2&&Arrays.equals(s.queue.peek().value,Protocol.frame(3))&&s.queue.getLast().accessoryHandshake,"FW25 serializes battery polling with the tagged accessory owner status");
  byte[] confirmed=Protocol.frame(0x72,0xf4,0,s.accessoryNonce,0,0,0,0,0,0,4,1);
  s.receive(confirmed);check(s.normalControlsAvailable(),"confirmed accessory owner enables normal controls");
  int before=s.queue.size();s.setInternalLed(5,1);check(s.queue.size()==before+1&&s.queue.getLast().accessoryOwnerRequired&&Arrays.equals(s.queue.getLast().value,Protocol.internalLed(5,1)),"owner can request alternating one-second internal lights");
  before=s.queue.size();s.setInternalLed(6,0);check(s.queue.size()==before,"old firmware never receives a pulse pattern");
  check(NotificationBridge.syncs==0,"no indicators synced before authenticated controls");
  s.receive(Protocol.frame(0x72,0xf2,1,0,1,0x2e,5));
  check(NotificationBridge.syncs==1,"authenticated capability reply syncs indicators");
  check(s.supportsInternalLedMode(6)&&s.supportsInternalLedMode(7),"control capability enables new LED modes");
  before=s.queue.size();s.setInternalLed(7,0);check(s.queue.size()==before+1&&Arrays.equals(s.queue.getLast().value,Protocol.internalLed(7,0)),"owner can request all internal lights");
  s.accessoryOwner=false;s.queue.removeIf(op->op.accessoryOwnerRequired);
  check(s.queue.stream().noneMatch(op->op.accessoryOwnerRequired),"owner loss discards queued accessory mutations");
  before=s.queue.size();s.setInternalLed(1,0);check(!s.accessoryOwner&&!s.normalControlsAvailable()&&s.queue.size()==before,"owner loss immediately blocks accessory controls");
  Service estimate=new Service();estimate.firmware="RT11C_1.04.28_261130";estimate.battery=82;estimate.batteryCharging=1;estimate.batteryMillivolts=3900;
  check(estimate.getBattery()==45,"3.90V active charge uses the conservative voltage estimate, not firmware 82percent");
  estimate.battery=39;estimate.batteryCharging=0;estimate.batteryMillivolts=3763;
  check(estimate.getBattery()==40,"3.763V after removal stays near the charged estimate instead of falling forty points");
  estimate.batteryCharging=1;estimate.batteryMillivolts=4080;check(estimate.getBattery()==100,"4.08V full point remains 100percent");
  int previous=-1;boolean monotonic=true;
  for(int mv=3150;mv<=4200;mv++){estimate.batteryMillivolts=mv;int percent=estimate.getBattery();monotonic&=percent>=previous&&percent<=100;previous=percent;}
  check(monotonic,"charging estimate is monotonic and bounded");
  estimate.batteryMillivolts=-1;estimate.battery=82;check(estimate.getBattery()==82,"missing voltage preserves the checked firmware fallback");
  estimate.firmware="RT11C_1.04.24_261130";estimate.basBattery=44;estimate.batteryMillivolts=3900;check(estimate.getBattery()==44,"older diagnostic percentage source is unchanged");
  estimate.firmware="RT11C_1.04.28_261130";estimate.batteryCharging=0;estimate.start();check(estimate.handler.lastDelay==60000,"off-charger telemetry drops to one poll per minute");
  estimate.batteryCharging=1;estimate.handler.fire(estimate.batteryPoll);check(estimate.handler.lastDelay==5000,"active charging retains five-second feedback");
  Ui ui=new Ui();ui.refresh();check(ui.battery.value.equals("—%")&&ui.battery.description.equals("Ring battery percentage unavailable"),"unavailable view is explicit");
  ui.service=new Service();ui.service.receive(Protocol.frame(3,12,1));ui.refresh();
  check(ui.battery.value.equals("12%")&&ui.batteryDetail.value.equals("External power")&&ui.batteryDetail.visibility==View.VISIBLE,"percentage/input-presence visible and accessible without active-charge claim");
  ui.service.batteryCharging=0;ui.refresh();check(ui.battery.value.equals("12%")&&ui.batteryDetail.visibility==View.GONE,"no input-presence label when boolean0");
  ui.service.battery=-1;ui.service.batteryCharging=1;ui.refresh();check(ui.battery.value.equals("—%")&&ui.battery.description.equals("Ring battery percentage unavailable"),"unknown percentage never becomes inferred battery/power measurement");
  Locale.setDefault(Locale.US);ui.service.basBattery=58;ui.service.batteryMillivolts=3842;ui.refresh();
  check(ui.battery.value.equals("58%")&&ui.batteryDetail.value.equals("3.84 V")&&ui.batteryDetail.visibility==View.VISIBLE,"percent and voltage appear together without a power claim");
  ui.service.close();ui.refresh();check(ui.battery.value.equals("—%")&&ui.batteryDetail.visibility==View.GONE,"disconnect clears both displayed values");
  System.out.println("Battery service PASS: "+checks+" actual-method assertions; no device access");
 }
}
'''
with tempfile.TemporaryDirectory(prefix='pwnring-battery-service-') as temp:
    out = Path(temp)
    test = out / 'BatteryServiceCheck.java'
    test.write_text(java)
    subprocess.run(['javac','--release','8','-d',str(out),str(ROOT/'src/com/bako/ringlab/Protocol.java'),str(test)],check=True,timeout=30)
    subprocess.run(['java','-cp',str(out),'BatteryServiceCheck'],check=True,timeout=30)
