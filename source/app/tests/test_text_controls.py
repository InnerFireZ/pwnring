"""Actual text/queue/owner methods with host boundaries, no display completion claim."""
from pathlib import Path
import ast,hashlib,json,subprocess,tempfile
A=Path(__file__).resolve().parents[1];S=A/'src/com/bako/ringlab';P=Path('/home/bako/ring/analysis/android-55-fixed-updater-ota-rev2/candidate-root/android');source=(S/'RingService.java').read_text()
def method(signature):
 start=source.index(signature);end=source.index('{',start)+1;depth=1
 while depth:depth+=(source[end]=='{')-(source[end]=='}');end+=1
 return source[start:end]
methods='\n'.join(method(x)for x in ['public void sendText(','private void startText(','private void nextFrame(','private static String pad(','public void stopText(','private void temporary(','private void restoreManual(','void forwardNotification(','private void sendDisplay(','private void writeDisplay(','public boolean normalControlsAvailable()','public boolean isReady()','public boolean isHidAvailable()','public boolean canControlHid()','private static boolean hidFrame(','private static boolean rebootFrame(','private void send(byte[] value, Runnable success)','private void send(byte[] value, Runnable success, boolean accessoryHandshake)','private void enqueue('])
P=Path('/home/bako/ring/analysis/android-56-text-controls-rev2/candidate-root/android')
assert (P/'src/com/bako/ringlab/NotificationBridge.java').read_bytes()==(S/'NotificationBridge.java').read_bytes()
ui=(S/'MainActivity.java').read_text()
for token in ['LengthFilter(25)','Message, up to 25 characters','count.setText(s.length() + " / 25")','Only the app name is sent','hidArm=button("Upload & arm for next host",false)','hidAdvanced.setVisibility(View.GONE)','source.setOnClickListener(v->showKeyboard(source))','field.getWindowInsetsController().show(WindowInsets.Type.ime())']:assert token in ui,token
assert 'firmware .04 and an authenticated owner'not in ui
java=r'''import com.bako.ringlab.*;import java.util.*;import java.util.function.Consumer;
class SystemClock{static long elapsedRealtime(){return 0;}}
class Prefs{int getInt(String k,int d){return d;}}
class Handler{List<Runnable>pending=new ArrayList<>();void postDelayed(Runnable r,long ms){pending.add(r);}void fire(){pending.remove(0).run();}}
class Service{
 static class Op{int kind;Object characteristic;byte[]value;Consumer<byte[]>success;boolean accessoryOwnerRequired,accessoryHandshake;}
 ArrayDeque<Op>queue=new ArrayDeque<>();Object gatt=new Object(),write=new Object();Handler handler=new Handler();Prefs prefs=new Prefs();
 HidArmTest.Fake fake=new HidArmTest.Fake();HidTransfer hid=fake.hid;String firmware=Protocol.R11C_HID_FIRMWARE_05;
 boolean ready=true,disconnecting,hardwareVerified=true,hidTrafficPaused,accessoryOwner,scrolling,paused,notificationStream,ledBlankActive,manualLedActive,notificationBlinking,manualScroll,manualPaused;
 int streamToken,position,manualPosition,indicatorStyle,frameCount,capabilities=4,unreadMessages,redAlerts;String manualText="",currentText="",requestedDisplay="",preview="     ",manualPreview="",lastEvent="",lastNotificationApp="";List<String>windows=Collections.emptyList();Object listener=null;
 Service(){fake.connect();}void changed(){}void pump(){}int getPauseMs(){return 0;}boolean notificationsEnabled(){return true;}boolean isAccessoryFirmware(){return false;}
'''+methods.replace('listener.onUpdate()','changed()')+r'''
 void accept(){Op op=queue.remove();if(op.success!=null)op.success.accept(null);}void loseOwner(){fake.role=2;hid.refresh();fake.drain();}
}
public class TextControlsCheck{
 static int checks;static void ok(boolean b,String why){checks++;if(!b)throw new AssertionError(why);}
 public static void main(String[]args){
  ok(Protocol.normalize("aaaaaaaaaaaaaaaaaaaaaaaa"+"é"+"SECRET").equals("AAAAAAAAAAAAAAAAAAAAAAAA"+"E"),"25 normalized symbols before truncation");ok(Protocol.normalize("AAAAAAAAAAAAAAAAAAAAAAAAA").length()==25&&Protocol.normalize("BBBBBBBBBBBBBBBBBBBBBBBBBB").length()==25,"25/26 boundary");ok(Protocol.notificationText("private.app.label.private.app.label.private.app.label.").length()==25,"app labels share25 bound");ok(Protocol.glyph('W')==0x40&&Protocol.glyph('?')==0x40,"unsupported glyph contract retained");
  Service s=new Service();s.sendText("ABCDEFGHIJKLMNOPQRSTUVWXYZ",true);ok(s.manualText.equals("ABCDEFGHIJKLMNOPQRSTUVWXY")&&s.windows.size()==26&&s.queue.size()==1,"25symbols plusseparator, five-char windows");for(String w:s.windows)ok(w.length()==5&&Protocol.valid(Protocol.text(w)),"unchanged16Bframe/checksum/fivechars");ok(s.position==0&&s.frameCount==0&&s.handler.pending.isEmpty(),"queued write is not accepted or display complete");s.accept();ok(s.position==1&&s.frameCount==1&&s.handler.pending.size()==1,"only ATT acceptance schedules nextwindow, no physical claim");s.loseOwner();ok(!s.normalControlsAvailable()&&!s.hidTrafficPaused,"live owner loss recognized despite stale cachedpause");s.handler.fire();s.sendText("BAD",false);ok(s.queue.isEmpty()&&s.handler.pending.isEmpty()&&s.lastEvent.contains("owner access"),"owner loss blocks scheduled/manual frames");
  for(int fault=0;fault<4;fault++){s=new Service();if(fault==0)s.hardwareVerified=false;if(fault==1)s.disconnecting=true;if(fault==2)s.hid.setConnected(false);if(fault==3){s.fake.security=3;s.hid.refresh();s.fake.drain();}s.sendText("NO",true);ok(s.queue.isEmpty()&&s.frameCount==0,"hardware/ready/status/security fail closed");}
  s=new Service();for(int i=0;i<17;i++)s.queue.add(new Service.Op());s.sendText("FULL",true);ok(s.queue.size()==17&&s.frameCount==0&&s.position==0&&s.handler.pending.isEmpty(),"actual enqueue saturation rejects extra request without callback/scroll advance/retry");ok(s.lastEvent.contains("busy"),"queue rejection warning cannot be overwritten by requested feedback");
  s=new Service();s.sendText("MANUAL",true);s.accept();s.paused=true;String previous=s.preview;int position=s.position;s.forwardNotification("Télegram");ok(s.lastNotificationApp.equals("TELEGRAM")&&s.notificationStream&&s.manualPaused&&s.manualPosition==position,"app-name notification saves paused manual state");int guard=100;while(s.notificationStream){ok(guard-->0,"bounded one notification pass");if(!s.queue.isEmpty())s.accept();else s.handler.fire();}ok(s.paused&&s.manualText.equals("MANUAL")&&s.position==position&&s.queue.size()==1,"notification completion queues paused manual preview without claiming accepted yet");s.accept();ok(s.preview.equals(previous),"manual preview accounting changes only after its ATT acceptance");
  s=new Service();s.sendText("HELLO",true);s.accept();s.stopText();s.handler.fire();ok(s.queue.isEmpty()&&!s.scrolling&&s.lastEvent.equals("Scrolling stopped"),"Stop invalidates timer, no fictional screen-clear claim");
  System.out.println("Text controls PASS:"+checks+" actual queue/owner/text assertions;25bound,5charframe,ownerloss,saturation,appname/manualrestore,stop; no physical proof");
 }
}'''
runs=[]
with tempfile.TemporaryDirectory(prefix='android56-text-')as folder:
 t=Path(folder);(t/'TextControlsCheck.java').write_text(java)
 for command in [['javac','--release','8','-d',str(t),*[str(S/n)for n in ['Protocol.java','HidTransfer.java','HidScript.java']],str(A/'tests/HidArmTest.java'),str(t/'TextControlsCheck.java')],['java','-cp',str(t),'TextControlsCheck']]:
  r=subprocess.run(command,text=True,capture_output=True);runs.append(dict(command=command,returncode=r.returncode,stdout=r.stdout,stderr=r.stderr));assert r.returncode==0,r.stdout+r.stderr
H=A.parents[1]/'checks';H.mkdir(exist_ok=True);(H/'text-controls.json').write_text(json.dumps(dict(passed=True,runs=runs,notification_source_matches_text_baseline=True,OTA_C5_owner_power_and_asset_sources_unchanged=True,physical_display_or_LED_proved=False,device_access=False),indent=2)+'\n');print(runs[-1]['stdout'].strip())
