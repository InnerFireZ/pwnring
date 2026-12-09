#!/usr/bin/env python3
"""Exercise actual service/setup handoff methods without Bluetooth or preference loss."""
from pathlib import Path
import subprocess,tempfile
ROOT=Path(__file__).resolve().parents[1]
service=(ROOT/'src/com/bako/ringlab/RingService.java').read_text()
activity=(ROOT/'src/com/bako/ringlab/MainActivity.java').read_text()
def method(source,signature):
    start=source.index(signature);at=source.index('{',start)+1;depth=1
    while depth:
        depth+=(source[at]=='{')-(source[at]=='}');at+=1
    return source[start:at]
methods='\n'.join(method(service,s) for s in ['public boolean hasActiveConnection()','public boolean prepareForFirmwareSetup()','private void disconnectNow()','private void disconnectNow(boolean manual)'])
navigation=method(activity,'private void openFirmwareSetup()')
java='''import java.util.*;
class Prefs {boolean manual;int writes;Prefs edit(){return this;}Prefs putBoolean(String k,boolean v){if(!k.equals("manual_disconnect"))throw new AssertionError(k);manual=v;writes++;return this;}void apply(){}}
class Hid {boolean busy;boolean isBusy(){return busy;}}
class Handler {Runnable delayed;long delay;void removeCallbacks(Runnable r){}void postDelayed(Runnable r,long d){delayed=r;delay=d;}}
class Protocol {static byte[] buttonMode(int mode){return new byte[]{(byte)mode};}}
class FirmwareActivity {}
class Intent {Intent(Object c,Class<?> target){if(target!=FirmwareActivity.class)throw new AssertionError();}}
class Handoff {
 Prefs prefs=new Prefs();Hid hid=new Hid();Handler handler=new Handler();Object gatt;
 ArrayDeque<Object> queue=new ArrayDeque<>();Runnable singleTap,batteryPoll,connectTimeout,buttonControlTimeout,disconnectTimeout;
 boolean desired,disconnecting,ready,hidTrafficPaused,scrolling,paused,exclusive;int streamToken,ledToken,indicatorStyle,finished,sent,updates;long firstTap;
 String lastEvent="",status="";
 void changed(){updates++;}void cancelNotificationBlink(){}void stopHidReturnScan(){}boolean hasExclusiveButtonControls(){return exclusive;}
 void send(byte[] packet,Object done){sent++;if(!Arrays.equals(packet,new byte[]{0}))throw new AssertionError();}
 void finishDisconnect(){gatt=null;ready=false;disconnecting=false;finished++;}
 String getLastEvent(){return lastEvent;}
'''+methods+'''
 void manualDisconnect(){disconnectNow();}
}
class Main {
 Handoff service;boolean pendingConnect=true,opened;String toast="";
 void toast(String value){toast=value;}void startActivity(Intent intent){opened=true;}
'''+navigation+'''
 void open(){openFirmwareSetup();}
}
public class SetupHandoffCheck {
 static int checks;static void check(boolean x){checks++;if(!x)throw new AssertionError("check "+checks);}
 public static void main(String[] args){
  Handoff h=new Handoff();check(!h.hasActiveConnection());h.desired=true;check(h.hasActiveConnection());h.desired=false;h.gatt=new Object();check(h.hasActiveConnection());h.gatt=null;h.disconnecting=true;check(h.hasActiveConnection());
  h=new Handoff();h.gatt=new Object();h.desired=true;h.queue.add(new Object());check(h.prepareForFirmwareSetup());check(h.finished==1&&!h.hasActiveConnection()&&h.queue.isEmpty());check(h.prefs.writes==0&&!h.prefs.manual);
  h=new Handoff();h.prefs.manual=true;check(h.prepareForFirmwareSetup()&&h.prefs.manual&&h.prefs.writes==0);
  h=new Handoff();h.hid.busy=true;h.gatt=new Object();h.desired=true;check(!h.prepareForFirmwareSetup());check(h.gatt!=null&&h.desired&&h.finished==0&&h.prefs.writes==0&&!h.lastEvent.isEmpty());
  h=new Handoff();h.gatt=new Object();h.desired=h.ready=h.exclusive=true;check(h.prepareForFirmwareSetup());check(h.sent==1&&h.finished==0&&h.hasActiveConnection()&&h.handler.delay==1500&&h.prefs.writes==0);h.handler.delayed.run();check(!h.hasActiveConnection()&&h.finished==1);
  h=new Handoff();h.manualDisconnect();check(h.prefs.manual&&h.prefs.writes==1&&h.finished==1);
  Main m=new Main();m.open();check(m.opened&&!m.pendingConnect);
  m=new Main();m.service=new Handoff();m.service.hid.busy=true;m.open();check(!m.opened&&!m.toast.isEmpty());
  m=new Main();m.service=new Handoff();m.service.gatt=new Object();m.open();check(m.opened&&m.service.finished==1&&m.service.prefs.writes==0);
  System.out.println("Setup handoff PASS: "+checks+" checks; idle service, active link, busy transfer, delayed cleanup, navigation and preserved preferences.");
 }
}'''
with tempfile.TemporaryDirectory(prefix='pwnring-setup-',dir='/tmp') as directory:
    d=Path(directory);p=d/'SetupHandoffCheck.java';p.write_text(java)
    subprocess.run(['javac','--release','8','-d',str(d),str(p)],check=True,timeout=30)
    subprocess.run(['java','-cp',str(d),'SetupHandoffCheck'],check=True,timeout=30)
