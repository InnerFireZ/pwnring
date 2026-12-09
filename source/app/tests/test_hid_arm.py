#!/usr/bin/env python3
"""Actual ARM controller, service methods and UI callback/state with bounded models."""
from pathlib import Path
import subprocess,tempfile
ROOT=Path(__file__).resolve().parents[1];SRC=ROOT/'src/com/bako/ringlab'
service=(SRC/'RingService.java').read_text();ui=(SRC/'MainActivity.java').read_text()
def block(source,signature,include_signature=True):
 start=source.index(signature);body=source.index('{',start)+1;end=body;depth=1
 while depth:depth+=(source[end]=='{')-(source[end]=='}');end+=1
 return source[start:end] if include_signature else source[body:end-1]
service_methods='\n'.join(block(service,s) for s in ['public boolean isReady()','public boolean isHidAvailable()','public boolean isHidArmAvailable()','public boolean canControlHid()','public boolean canRebootRing()','private boolean prepareHidOperation()','public void uploadAndArmHid(','public void disarmHid()','public void cancelHid()','public void exitHid()','private void hidUpdated()','private static boolean hidFrame('])
ui_methods='\n'.join(block(ui,s) for s in ['private static String hidCoreStatusText(','private void refreshHid()'])
callback=block(ui,'hidArm.setOnClickListener(v->{',False)
assert '@Override public boolean canArm(){return isHidArmAvailable();}' in service
java=r'''import com.bako.ringlab.*;import java.util.*;
class View {boolean enabled=true;float alpha;void setEnabled(boolean v){enabled=v;}void setAlpha(float v){alpha=v;}}
class Button extends View{}class TextView extends View {String text="";void setText(String s){text=s;}}
class EditText extends TextView {String getText(){return text;}void userEdit(String s){if(enabled)text=s;}}
class Spinner extends View {int position;int getSelectedItemPosition(){return position;}void userSelect(int p){if(enabled)position=p;}}
class Prefs {Map<String,Object> values=new HashMap<>();Prefs edit(){return this;}Prefs putBoolean(String k,boolean v){values.put(k,v);return this;}Prefs putString(String k,String v){values.put(k,v);return this;}Prefs putInt(String k,int v){values.put(k,v);return this;}void apply(){}boolean getBoolean(String k,boolean d){return values.containsKey(k)?(Boolean)values.get(k):d;}}
class Handler {List<Runnable>posted=new ArrayList<>();void post(Runnable r){posted.add(r);}}
class NotificationBridge {static void syncIndicators(){}}
class Service {
 static class Op {int kind;byte[] value,hidRequest;}ArrayDeque<Op>queue=new ArrayDeque<>();
 HidArmTest.Fake fake=new HidArmTest.Fake();HidTransfer hid=fake.hid;Prefs prefs=new Prefs();Handler handler=new Handler();Runnable uiChanged;
 String firmware=Protocol.R11C_HID_FIRMWARE_04,lastEvent="";boolean ready=true,disconnecting,hardwareVerified=true,hidTrafficPaused,hidHandoffRequested,desired=true,phoneBonded=true,accessoryOwner,ownerRecoveryPending,ownerClaimPending;int pendingButtonMode=-1,pauses,disconnects,recoveries,reconnects;
 Service(){fake.changedHook=()->hidUpdated();}
 void changed(){if(uiChanged!=null)uiChanged.run();}void pauseHidTraffic(){pauses++;hidTrafficPaused=true;}void startNormalControls(){}void disconnectNow(){disconnects++;ready=false;hid.setConnected(false);}
 void waitForHidAutoReturn(){disconnects++;ready=false;hid.setConnected(false);}
 void clearOwnerClaim(){ownerClaimPending=false;}void recoverOwnerAccess(){recoveries++;}void beginConnect(){reconnects++;}
 HidTransfer getHidTransfer(){return hid;}boolean isAccessoryFirmware(){return Protocol.accessoryFirmware(firmware);}boolean isHidPhoneBonded(){return phoneBonded;}boolean isHidHandoff(){return prefs.getBoolean("hid_handoff",false);}int getHidCoreStatus(){return hid.isStatusKnown()?hid.getCoreStatus():-1;}String getLastEvent(){return lastEvent;}
'''+service_methods+r'''}
public class HidArmUiServiceCheck {
 static int checks;static void check(boolean b,String why){checks++;if(!b)throw new AssertionError(why);}
 Service service=new Service();Prefs prefs=service.prefs;TextView hidStatus=new TextView(),hidAccess=new TextView(),result=new TextView();
 Button hidUpload=new Button(),hidPhone=new Button(),hidHost=new Button(),hidArm=new Button(),hidDisarm=new Button(),hidCancel=new Button(),hidExit=new Button(),hidReboot=new Button(),hidTemplate=new Button();
 EditText hidNameEditor=new EditText(),hidSourceEditor=new EditText();Spinner hidTargetEditor=new Spinner();
 int hidOsPosition=HidScript.LINUX-1;int hidTargetByte(){return (hidTargetEditor.position<4?hidTargetEditor.position:hidOsPosition)+1;}
 HidArmUiServiceCheck(){hidNameEditor.text="PWN_KEYS";hidSourceEditor.text="STRING current editor\nENTER";service.uiChanged=()->refreshHid();service.fake.connect();refreshHid();}
 void enabled(View v,boolean enabled){v.setEnabled(enabled);v.setAlpha(enabled?1:.42f);}
 void clickArm(){EditText name=hidNameEditor,source=hidSourceEditor;Spinner target=hidTargetEditor;
'''+callback+r'''}
'''+ui_methods+r'''
 public static void main(String[] args){
  HidArmUiServiceCheck u=new HidArmUiServiceCheck();u.hidNameEditor.userEdit("FRESH_KEYS");u.hidSourceEditor.userEdit("STRING fresh visible\nENTER");u.hidTargetEditor.userSelect(2);byte[] wanted=HidScript.compile("FRESH_KEYS",HidScript.WINDOWS,"STRING fresh visible\nENTER").bytes();
  check(u.hidArm.enabled&&!u.hidDisarm.enabled,"owner/.04/MODEoff enables upload+arm only");u.clickArm();check(u.service.hid.isArming()&&!u.service.isHidHandoff()&&u.service.fake.arms()==0,"click starts upload, not confirmed arm/handoff");
  check(!u.service.desired&&u.prefs.getBoolean("manual_disconnect",false),"explicit arm upload pauses auto-reconnect even if later ACK is lost");
  check(!u.hidNameEditor.enabled&&!u.hidSourceEditor.enabled&&!u.hidTargetEditor.enabled&&!u.hidTemplate.enabled,"visible editor/name/target/template frozen during chain");
  u.hidNameEditor.userEdit("wrong later name");u.hidSourceEditor.userEdit("STRING wrong later");u.hidTargetEditor.userSelect(0);check(u.hidNameEditor.text.equals("FRESH_KEYS")&&u.hidSourceEditor.text.equals("STRING fresh visible\nENTER")&&u.hidTargetEditor.position==2,"user edits cannot change pending visible intent");
  u.service.fake.reach(HidTransfer.ARM);check(u.service.handler.posted.isEmpty()&&!u.service.isHidHandoff()&&!u.hidNameEditor.enabled,"COMMIT alone never hands off; editors frozen until ARM ACK");
  u.service.fake.drain();check(Arrays.equals(Arrays.copyOf(u.service.fake.bytes,u.service.fake.total),wanted),"actual UI callback uploads exact current visible name/target/script");
  check(u.service.isHidHandoff()&&u.service.handler.posted.size()==1&&u.service.disconnects==0,"matching ARM ACK alone schedules existing deferred handoff");
  check(u.service.lastEvent.contains("does not run the script")&&u.service.lastEvent.contains("native keyboard link")&&!u.service.lastEvent.contains("tap runs"),"truthful next-host/native-ACL guidance without manual tap");
  check(u.hidNameEditor.enabled&&!u.hidArm.enabled&&u.hidDisarm.enabled,"acknowledged MODE+ARMED gates controls");
  u.service.prefs.putBoolean("hid_handoff",false);int posts=u.service.handler.posted.size(),written=u.service.fake.wire.size();u.service.uploadAndArmHid(HidArmTest.profile());check(u.service.handler.posted.size()==posts&&u.service.fake.wire.size()==written&&!u.service.isHidHandoff(),"rejected MODEon arm cannot reuse a previous ARM completion for handoff");
  u.service.prefs.putBoolean("hid_handoff",false).putBoolean("manual_disconnect",false);u.service.desired=true;u.service.disarmHid();check(!u.service.hid.getStatus().contains("execution disarmed;"),"disarm pending is not claimed completed");check(!u.service.desired&&u.prefs.getBoolean("manual_disconnect",false),"uncertain DISARM cannot initiate a fresh connection");u.service.fake.drain();u.refreshHid();check((u.service.hid.getFlags()&HidTransfer.ARMED)==0&&(u.service.hid.getFlags()&HidTransfer.HID_MODE)!=0&&!u.hidDisarm.enabled,"owner DISARM ACK clears ticket and retains keyboard MODE");
  u=new HidArmUiServiceCheck();u.clickArm();u.service.cancelHid();
  // Drop superseded queue entries using the actual controller's currency guard.
  final HidArmTest.Fake cancelled=u.service.fake;cancelled.queued.removeIf(s->!cancelled.hid.isCurrentRequest(s.frame));cancelled.drain();u.refreshHid();check(cancelled.arms()==0&&!u.service.hid.isArming()&&u.hidNameEditor.enabled&&u.service.handler.posted.isEmpty(),"Cancel clears chain, thaws editor and prevents stale ARM/handoff");
  for(String fw:new String[]{Protocol.R11C_HID_FIRMWARE_04,Protocol.R11C_HID_FIRMWARE_05,Protocol.R11C_HID_FIRMWARE_06,Protocol.R11C_HID_FIRMWARE_07,Protocol.R11C_HID_FIRMWARE_08,Protocol.R11C_HID_FIRMWARE_09}){
   u=new HidArmUiServiceCheck();u.service.firmware=fw;u.refreshHid();check(u.hidArm.enabled,"exact capability alias enables existing ARM UI: "+fw);u.clickArm();u.service.fake.reach(HidTransfer.ARM);check(!u.service.isHidHandoff()&&u.service.handler.posted.isEmpty(),"alias still waits matching ARM ACK");u.service.fake.drain();check(u.service.isHidHandoff()&&u.service.handler.posted.size()==1&&u.service.fake.arms()==1,"alias ARM ACK confirms one pending ticket/handoff");u.service.disarmHid();u.service.fake.drain();check((u.service.hid.getFlags()&HidTransfer.ARMED)==0&&(u.service.hid.getFlags()&HidTransfer.HID_MODE)!=0,"alias DISARM retains MODE");
   for(int fault=0;fault<4;fault++){u=new HidArmUiServiceCheck();u.service.firmware=fw;if(fault==0)u.service.hardwareVerified=false;if(fault==1)u.service.disconnecting=true;if(fault==2){u.service.fake.role=2;u.service.hid.refresh();u.service.fake.drain();}if(fault==3){u.service.fake.flags|=HidTransfer.HID_MODE;u.service.hid.refresh();u.service.fake.drain();}u.refreshHid();int priorWrites=u.service.fake.wire.size();u.service.uploadAndArmHid(HidArmTest.profile());check(!u.hidArm.enabled&&u.service.fake.wire.size()==priorWrites,"alias retains hardware/ready/owner/MODE guard: "+fw+"/"+fault);}
  }
  for(String fw:new String[]{Protocol.R11C_HID_FIRMWARE,Protocol.R11C_HID_FIRMWARE_02,Protocol.R11C_HID_FIRMWARE_03,"RT11C_1.04.04_261128"}){u=new HidArmUiServiceCheck();u.service.firmware=fw;u.refreshHid();int count=u.service.fake.wire.size();u.service.uploadAndArmHid(HidArmTest.profile());check(!u.hidArm.enabled&&u.service.fake.wire.size()==count&&u.service.desired,"new operations require exact04/05/06 with no reconnect-side effects");}
  u=new HidArmUiServiceCheck();u.service.fake.role=2;u.service.hid.refresh();u.service.fake.drain();u.refreshHid();int count=u.service.fake.wire.size();u.service.uploadAndArmHid(HidArmTest.profile());u.service.disarmHid();check(!u.hidArm.enabled&&!u.hidDisarm.enabled&&u.service.fake.wire.size()==count,"guest cannot arm/disarm through UI/service");
  u=new HidArmUiServiceCheck();u.clickArm();u.service.fake.reach(HidTransfer.ARM);HidArmTest.Sent request=u.service.fake.queued.remove();u.service.fake.response(request);request.accepted.run();u.service.fake.timeout();u.refreshHid();check(!u.service.isHidHandoff()&&u.service.handler.posted.isEmpty()&&u.hidNameEditor.enabled&&u.hidStatus.text.contains("unknown")&&u.prefs.getBoolean("manual_disconnect",false)&&!u.service.desired,"lost ARM ACK says unknown and keeps automatic reconnect paused");
  u=new HidArmUiServiceCheck();u.clickArm();u.service.fake.drain();u.service.prefs.putBoolean("hid_handoff",false).putBoolean("manual_disconnect",false);u.service.desired=true;u.service.cancelHid();check(!u.service.desired&&u.prefs.getBoolean("manual_disconnect",false),"CANCEL of a known pending ticket pauses automatic reconnect before ACK");u.service.fake.drain();check((u.service.hid.getFlags()&HidTransfer.ARMED)==0,"CANCEL confirms ticket clear");
  u=new HidArmUiServiceCheck();u.service.fake.flags|=HidTransfer.HID_MODE;u.service.hid.refresh();u.service.fake.drain();u.refreshHid();check(u.hidAccess.text.contains("Input device"),"paired MODE without input subscription gets Bluetooth switch hint");
  u.service.fake.flags|=HidTransfer.SUBSCRIBED;u.service.hid.refresh();u.service.fake.drain();u.refreshHid();check(!u.hidAccess.text.contains("Input device"),"subscribed keyboard omits switch hint");
  u.service.fake.flags&=~HidTransfer.SUBSCRIBED;u.service.phoneBonded=false;u.service.hid.refresh();u.service.fake.drain();u.refreshHid();check(!u.hidAccess.text.contains("Input device"),"unpaired phone omits paired-device switch hint");
  u.service.phoneBonded=true;u.service.fake.flags&=~HidTransfer.HID_MODE;u.service.hid.refresh();u.service.fake.drain();u.refreshHid();check(!u.hidAccess.text.contains("Input device"),"normal MODEoff omits switch hint");
  u=new HidArmUiServiceCheck();u.service.prefs.putBoolean("manual_disconnect",true).putBoolean("hid_handoff",true);u.service.fake.flags|=HidTransfer.HID_MODE;u.service.hid.refresh();u.service.fake.drain();u.service.fake.role=0;u.service.exitHid();u.service.fake.drain();check(!u.service.prefs.getBoolean("manual_disconnect",true)&&!u.service.prefs.getBoolean("hid_handoff",true)&&!u.service.ownerRecoveryPending&&u.service.handler.posted.isEmpty()&&u.service.lastEvent.contains("Hold the ring button"),"EXIT clears handoff pause and gives the required two-hold reconfirmation order");
  u.service.ownerClaimPending=true;check(u.service.hid.requestOwnerClaim(),"owner recovery request starts");HidArmTest.Sent denied=u.service.fake.queued.remove();denied.accepted.run();u.service.hid.onFrame(HidArmTest.ack(denied,4,0,0,u.service.fake.flags,4,0));check(!u.service.ownerClaimPending&&u.service.lastEvent.contains("Owner session reset")&&u.service.handler.posted.size()==1,"denied owner claim clears false waiting state and schedules one clean session reset");u.service.handler.posted.remove(0).run();check(u.service.reconnects==1,"owner session reset neither retries claim nor waits for a manual reconnect");
  System.out.println("HID ARM UI/service PASS:"+checks+" checks; actual click/refresh/service methods,editor snapshot freeze,exact04/05/06 owner guards,ACK-only native handoff,cancel/disarm and unknown-state auto-reconnect pause; no devices.");
 }
}'''
with tempfile.TemporaryDirectory(prefix='hid-arm-ui-') as temp:
 p=Path(temp);(p/'HidArmUiServiceCheck.java').write_text(java)
 subprocess.run(['javac','--release','8','-d',p,*[SRC/n for n in ['HidScript.java','HidTransfer.java','Protocol.java']],ROOT/'tests/HidArmTest.java',p/'HidArmUiServiceCheck.java'],check=True,timeout=30)
 subprocess.run(['java','-cp',p,'HidArmTest'],check=True,timeout=30)
 subprocess.run(['java','-cp',p,'HidArmUiServiceCheck'],check=True,timeout=30)
