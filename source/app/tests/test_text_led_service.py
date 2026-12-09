#!/usr/bin/env python3
"""Execute service text/style frames and continuation guards; no physical LED claim."""
from pathlib import Path
import subprocess,tempfile
ROOT=Path(__file__).resolve().parents[1];SRC=ROOT/'src/com/bako/ringlab'
source=(SRC/'RingService.java').read_text()
def method(signature):
 start=source.index(signature);end=source.index('{',start)+1;depth=1
 while depth:depth+=(source[end]=='{')-(source[end]=='}');end+=1
 return source[start:end]
methods='\n'.join(method(s) for s in ('public void sendText(','private void startText(','private void nextFrame(','private static String pad(','public void stopText(','private void sendDisplay(','private void writeDisplay(','public void blinkLed(','private void blinkStep(','private static boolean hidFrame(','private boolean currentControlOp(','public void requestAccessoryOwner('))
java=r'''import com.bako.ringlab.Protocol;import java.util.*;
class SystemClock {static long elapsedRealtime(){return 0;}}
class Prefs {int getInt(String key,int fallback){return fallback;}}
class Handler {List<Runnable> pending=new ArrayList<>();void postDelayed(Runnable r,long delay){pending.add(r);}void fire(){Runnable r=pending.remove(0);r.run();}}
class Listener {int updates;void onUpdate(){updates++;}}
class Op {byte[] value,hidRequest;boolean accessoryHandshake;}
class HidTransfer {static final int BEGIN=1;boolean isCurrentRequest(byte[] packet){return false;}}
class Service {
 boolean ready=true,normal=true,leds=true,scrolling,paused,notificationStream,ledBlankActive,manualLedActive,notificationBlinking,manualScroll,manualPaused;
 int streamToken,position,manualPosition,indicatorStyle,frameCount,ledToken,capabilities=4,unreadMessages,redAlerts,starts,changes;
 String manualText="",currentText="",requestedDisplay="",preview="     ",lastEvent="";List<String>windows=Collections.emptyList();
 Handler handler=new Handler();Listener listener=new Listener();Prefs prefs=new Prefs();List<byte[]>sent=new ArrayList<>();
 boolean accessory,disconnecting,hidAvailable;int accessoryRequest=-1,accessoryNonce,hidRefreshes,hidClaims;Op ownerOp;
 HidTransfer hid=new HidTransfer();boolean canControlHid(){return false;}
 boolean normalControlsAvailable(){return ready&&normal;}boolean hasLedControls(){return normalControlsAvailable()&&leds;}boolean isAccessoryFirmware(){return accessory;}
 boolean isReady(){return ready;}boolean isHidAvailable(){return hidAvailable;}void refreshHid(){hidRefreshes++;}void requestHidOwnerClaim(){hidClaims++;}
 boolean hidTrafficPaused;boolean ledOnly(){return ledBlankActive;}int getPauseMs(){return 100;}
 void send(byte[] frame,Runnable accepted){sent.add(frame.clone());if(accepted!=null)accepted.run();}
 void send(byte[] frame,Runnable accepted,boolean handshake){ownerOp=new Op();ownerOp.value=frame;ownerOp.accessoryHandshake=handshake;}
 void changed(){changes++;}void restoreManual(){notificationStream=false;}void updateNotificationBlink(){}
'''+methods+r'''
 void display(String s){sendDisplay(s,null);}void frame(int token){nextFrame(token);}void step(int token,int style,int step,int total,int delay){blinkStep(token,style,step,total,delay);}
 boolean current(Op op){return currentControlOp(op);}
}
public class TextLedCheck {
 static int checks;static void check(boolean b,String why){checks++;if(!b)throw new AssertionError(why);}
 public static void main(String[]args){
  Service owner=new Service();owner.accessory=true;owner.requestAccessoryOwner(false);
  Op status=owner.ownerOp;check(status.accessoryHandshake&&owner.current(status),"accessory owner status enters BLE queue without a HID transfer");
  owner.requestAccessoryOwner(true);Op claim=owner.ownerOp;
  check(!owner.current(status)&&owner.current(claim),"new claim invalidates superseded status");
  claim.accessoryHandshake=false;check(!owner.current(claim),"untagged request still belongs to HID transfer");
  claim.accessoryHandshake=true;owner.disconnecting=true;check(!owner.current(claim),"claim cannot leave on a closing connection");
  Service unified=new Service();unified.accessory=unified.hidAvailable=true;
  unified.requestAccessoryOwner(false);unified.requestAccessoryOwner(true);
  check(unified.hidRefreshes==1&&unified.hidClaims==1&&unified.ownerOp==null,"FW28 owner buttons use the HID transfer and its persisted token counter");
  Service s=new Service();s.sendText("hello",false);check(s.sent.size()==1&&Arrays.equals(s.sent.get(0),Protocol.text("HELLO",0)),"static text correct protocol frame");
  check(s.lastEvent.equals("Text requested"),"ATT request does not claim physical display");
  for(int style=0;style<3;style++){s.indicatorStyle=style;s.display("12345");check(Arrays.equals(s.sent.get(s.sent.size()-1),Protocol.text("12345",style)),"indicator selector carried with unchanged glyph text");}
  s.capabilities=0;s.display("HELLO");check(Arrays.equals(s.sent.get(s.sent.size()-1),Protocol.text("HELLO")),"no advertised style capability retains plain text");
  s.normal=false;int count=s.sent.size();s.display("BAD");s.sendText("BAD",false);check(s.sent.size()==count&&s.lastEvent.contains("owner access"),"owner loss blocks display/manual text");
  s=new Service();s.sendText("ABCDEF",true);check(s.sent.size()==1&&Arrays.equals(s.sent.get(0),Protocol.text("ABCDE",0)),"scroll starts first five-character window");
  s.handler.fire();check(Arrays.equals(s.sent.get(1),Protocol.text("BCDEF",0)),"scroll advances only after accepted write");
  s.normal=false;count=s.sent.size();s.handler.fire();check(s.sent.size()==count&&s.handler.pending.isEmpty(),"scheduled scroll stops after owner loss");
  s=new Service();s.sendText("ABCDEF",true);s.stopText();count=s.sent.size();s.handler.fire();check(s.sent.size()==count&&!s.scrolling&&s.lastEvent.equals("Scrolling stopped"),"Stop invalidates old timer without inventing clear-screen semantics");
  for(String color:new String[]{"red","green"}){
   s=new Service();s.blinkLed(color,1,1);check(s.sent.size()==1,"first blink submitted");
   int style=color.equals("red")?2:1;check(Arrays.equals(s.sent.get(0),Protocol.text("     ",style)),"color selector matches requested indicator");
   s.handler.fire();check(Arrays.equals(s.sent.get(1),Protocol.text("     ",0)),"OFF selector follows ON");
   s.handler.fire();check(s.sent.size()==2&&!s.manualLedActive&&s.lastEvent.equals("Indicator blink requests complete"),"completion is request accounting only");
  }
  s=new Service();s.blinkLed("red",1,3);s.normal=false;count=s.sent.size();s.handler.fire();check(s.sent.size()==count&&s.handler.pending.isEmpty(),"scheduled blink stops on authorization loss");
  s=new Service();s.leds=false;s.blinkLed("red",1,3);check(s.sent.isEmpty(),"unadvertised indicator control blocked");
  s=new Service();s.blinkLed("blue",1,3);s.blinkLed("red",4,3);s.blinkLed("red",1,6);check(s.sent.isEmpty(),"invalid color/pattern/count blocked");
  s=new Service();s.display("     ");byte[] blank=s.sent.get(0);for(int i=4;i<9;i++)check(blank[i]==32,"blank digits preserved without changing selector");
  System.out.println("Text/LED service PASS: "+checks+" actual-method assertions; frame/status/owner-continuation guards; no device or visual output proof");
 }
}'''
with tempfile.TemporaryDirectory(prefix='pwnring-text-led-') as tmp:
 out=Path(tmp);test=out/'TextLedCheck.java';test.write_text(java)
 subprocess.run(['javac','--release','8','-d',out,SRC/'Protocol.java',test],check=True,timeout=30)
 subprocess.run(['java','-cp',out,'TextLedCheck'],check=True,timeout=30)
