#!/usr/bin/env python3
"""Actual hidUpdated method: .02/.03 mode-long guidance, preserved .01 branch."""
from pathlib import Path
import subprocess,tempfile
ROOT=Path(__file__).resolve().parents[1];SRC=ROOT/'src/com/bako/ringlab'
source=(SRC/'RingService.java').read_text();start=source.index('private void hidUpdated()');end=source.index('{',start)+1;depth=1
while depth:depth+=(source[end]=='{')-(source[end]=='}');end+=1
java=r'''import com.bako.ringlab.Protocol;import java.util.*;
class HidTransfer {static final int HID_MODE=4,OWNER_CLAIMED=32,ENTER=4,EXIT=6,ARM=7;boolean busy,known=true,autoReturn;int flags=HID_MODE,completed=ENTER;boolean isBusy(){return busy;}boolean isStatusKnown(){return known;}boolean hasAutoReturnCapability(){return known&&autoReturn;}int getFlags(){return flags;}int getCompletedOperation(){return completed;}}
class NotificationBridge {static int syncs;static void syncIndicators(){syncs++;}}
public class HandoffWordingCheck {
 static int checks;static void check(boolean v,String why){checks++;if(!v)throw new AssertionError(why);}
 static class Op {int kind=1;byte[] hidRequest,value;}ArrayDeque<Op>queue=new ArrayDeque<>();
 static class Prefs {Map<String,Boolean> values=new HashMap<>();Prefs edit(){return this;}Prefs putBoolean(String k,boolean v){values.put(k,v);return this;}void apply(){}}
 static class Handler {List<Runnable>posted=new ArrayList<>();void post(Runnable r){posted.add(r);}}
 HidTransfer hid=new HidTransfer();boolean hidHandoffRequested=true,hidTrafficPaused,control=true,accessoryOwner,ownerRecoveryPending,ownerClaimPending,ready=true,desired=true;String firmware,lastEvent="unchanged";Prefs prefs=new Prefs();Handler handler=new Handler();int disconnects,waits,normal,changes,reconnects;
 boolean hidFrame(byte[] b){return false;}boolean isAccessoryFirmware(){return Protocol.accessoryFirmware(firmware);}boolean canControlHid(){return control;}void disconnectNow(){disconnects++;}void waitForHidAutoReturn(){waits++;}void startNormalControls(){normal++;}void changed(){changes++;}void clearOwnerClaim(){ownerClaimPending=false;}void recoverOwnerAccess(){}void beginConnect(){reconnects++;}
'''+source[start:end]+r'''
 public static void main(String[] args){
  for(String firmware:new String[]{Protocol.R11C_HID_FIRMWARE_02,Protocol.R11C_HID_FIRMWARE_03,Protocol.R11C_HID_FIRMWARE_04,Protocol.R11C_HID_FIRMWARE_05,Protocol.R11C_HID_FIRMWARE_06,Protocol.R11C_HID_FIRMWARE_07,Protocol.R11C_HID_FIRMWARE_08,Protocol.R11C_HID_FIRMWARE_09}){
   HandoffWordingCheck s=new HandoffWordingCheck();s.firmware=firmware;Op old=new Op();old.hidRequest=new byte[]{1};Op ordinary=new Op();s.queue.add(old);s.queue.add(ordinary);s.hidUpdated();
   check(s.lastEvent.contains("Any target host can pair while keyboard mode stays on")&&s.lastEvent.contains("A fresh tap runs the profile")&&s.lastEvent.contains("hold exits keyboard mode"),".02/.03 give mode-long/run-tap guidance");
   check(!s.lastEvent.contains("tap the ring button to open pairing"),".02/.03 never tell user to run script for pairing");
   check(!s.hidHandoffRequested&&s.hidTrafficPaused&&s.queue.size()==1&&s.queue.peek()==ordinary,"matched ENTER keeps existing stale-queue cleanup");
   check(Boolean.TRUE.equals(s.prefs.values.get("hid_handoff"))&&Boolean.TRUE.equals(s.prefs.values.get("manual_disconnect")),"existing handoff preferences retained");
   check(s.handler.posted.size()==1&&s.disconnects==0,"disconnect remains deferred after matching ENTER");s.handler.posted.get(0).run();check(s.disconnects==1,"one deferred disconnect");
  }
  HandoffWordingCheck s=new HandoffWordingCheck();s.firmware=Protocol.R11C_HID_FIRMWARE;s.hidUpdated();check(s.lastEvent.contains("tap the ring button to open pairing")&&!s.lastEvent.contains("A fresh tap runs the profile"),".01 legacy guidance unchanged");
  s=new HandoffWordingCheck();s.firmware=Protocol.R11C_HID_FIRMWARE_03;s.hid.completed=99;s.hidUpdated();check(s.lastEvent.equals("unchanged")&&s.handler.posted.isEmpty()&&s.prefs.values.isEmpty(),"no handoff instruction or disconnect without matching ENTER");
  s=new HandoffWordingCheck();s.firmware=Protocol.ACCESSORY_FIRMWARE_31;s.hid.autoReturn=true;s.hid.completed=HidTransfer.ARM;s.hidUpdated();check(s.lastEvent.contains("reconnects automatically")&&s.handler.posted.size()==1,"live capability explains automatic return");s.handler.posted.get(0).run();check(s.waits==1&&s.disconnects==0,"capable ARM starts passive return wait instead of a normal disconnect");
  s=new HandoffWordingCheck();s.firmware=Protocol.R11C_HID_FIRMWARE_03;s.hid.busy=true;s.hidUpdated();check(s.handler.posted.isEmpty()&&s.lastEvent.equals("unchanged"),"busy transfer leaves handoff untouched");
  s=new HandoffWordingCheck();s.hid.known=false;s.hidUpdated();check(!s.hidHandoffRequested&&s.handler.posted.isEmpty(),"unknown status clears request without disconnect");
  s=new HandoffWordingCheck();s.hid.flags=0;s.hidTrafficPaused=true;s.hidUpdated();check(!s.hidTrafficPaused&&s.normal==1&&NotificationBridge.syncs==1,"normal-mode control restart unchanged");
  System.out.println("HID handoff wording PASS:"+checks+" checks; actual hidUpdated method,.02/.03/.04/.05/.06 mode-long/.01 legacy,matching-ENTER-only deferred disconnect; controller state modeled,no devices.");
 }
}'''
with tempfile.TemporaryDirectory(prefix='hid-handoff-wording-') as temp:
 p=Path(temp);(p/'HandoffWordingCheck.java').write_text(java)
 subprocess.run(['javac','--release','8','-d',p,SRC/'Protocol.java',p/'HandoffWordingCheck.java'],check=True,timeout=30)
 subprocess.run(['java','-cp',p,'HandoffWordingCheck'],check=True,timeout=30)
