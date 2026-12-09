#!/usr/bin/env python3
"""Real listener/service/shortcut methods, with poisoned private notification extras."""
from pathlib import Path
import subprocess,tempfile
ROOT=Path(__file__).resolve().parents[1];SRC=ROOT/'src/com/bako/ringlab'
service=(SRC/'RingService.java').read_text();activity=(SRC/'MainActivity.java').read_text();listener=(SRC/'NotificationBridge.java').read_text()
def method(source,signature):
 start=source.index(signature);at=source.index('{',start)+1;depth=1
 while depth:depth+=(source[at]=='{')-(source[at]=='}');at+=1
 return source[start:at]
assert 'notification_app_only' not in service+listener
assert 'appNamesOnly' not in activity and 'Only the app name appears.' in activity
for field in ('EXTRA_TITLE','EXTRA_TEXT','EXTRA_BIG_TEXT','getCharSequence'):assert field not in listener
methods='\n'.join(method(service,s) for s in ('void forwardNotification(String appName)','private void temporary(String text, boolean scroll)','private void restoreManual()','private void button(String pressKind)'))
files={
'android/os/Bundle.java':'''package android.os;public class Bundle {public boolean messaging;public int contentReads;
 public CharSequence getCharSequence(String key){contentReads++;throw new AssertionError("Private title/body read: "+key);}
 public boolean containsKey(String key){if(!key.equals("messages"))throw new AssertionError(key);return messaging;}}''',
'android/app/Notification.java':'''package android.app;public class Notification {
 public static final String EXTRA_MESSAGES="messages",EXTRA_TITLE="PRIVATE TITLE",EXTRA_TEXT="PRIVATE BODY",EXTRA_BIG_TEXT="PRIVATE FULL MESSAGE";
 public static final int FLAG_ONGOING_EVENT=2,FLAG_GROUP_SUMMARY=512;public int flags;public String category;public android.os.Bundle extras=new android.os.Bundle();public String getChannelId(){return "messages";}}''',
'android/content/pm/ApplicationInfo.java':'package android.content.pm;public class ApplicationInfo {public String packageName;public ApplicationInfo(String p){packageName=p;}}',
'android/content/pm/PackageManager.java':'''package android.content.pm;public class PackageManager {
 public static class NameNotFoundException extends Exception {}
 public ApplicationInfo getApplicationInfo(String p,int flags)throws NameNotFoundException{if(p.equals("missing.pkg"))throw new NameNotFoundException();return new ApplicationInfo(p);}
 public CharSequence getApplicationLabel(ApplicationInfo a){return a.packageName.equals("chat.app")?"Télegram":a.packageName.equals("phone.app")?"Phone":a.packageName.equals("com.bako.wristlock")?"Protect+":a.packageName;}}''',
'android/service/notification/StatusBarNotification.java':'''package android.service.notification;public class StatusBarNotification {
 public String pkg,key;public long time;public android.app.Notification notification;
 public StatusBarNotification(String p,String k,long t,android.app.Notification n){pkg=p;key=k;time=t;notification=n;}
 public String getPackageName(){return pkg;}public String getKey(){return key;}public long getPostTime(){return time;}public android.app.Notification getNotification(){return notification;}}''',
'android/service/notification/NotificationListenerService.java':'''package android.service.notification;public class NotificationListenerService {
 public static StatusBarNotification[] active=new StatusBarNotification[0];public void onListenerConnected(){}public void onListenerDisconnected(){}public void onDestroy(){}
 public void onNotificationPosted(StatusBarNotification n){}public void onNotificationRemoved(StatusBarNotification n){}
 public StatusBarNotification[] getActiveNotifications(){return active;}public String getPackageName(){return "com.bako.ringlab";}
 public android.content.pm.PackageManager getPackageManager(){return new android.content.pm.PackageManager();}}''',
'android/view/KeyEvent.java':'package android.view;public class KeyEvent {public static final int KEYCODE_MEDIA_PLAY_PAUSE=85,KEYCODE_MEDIA_NEXT=87;}',
'com/bako/ringlab/RingService.java':'''package com.bako.ringlab;import java.util.*;import java.text.SimpleDateFormat;import android.view.KeyEvent;
public class RingService {
 static RingService running;boolean ready=true,normal=true,hidTrafficPaused,disconnecting,notificationStream,scrolling,paused,manualScroll=true,manualPaused;
 int position,manualPosition,streamToken,battery=50,starts,updates,green,red;String preview="MANUA",manualPreview="",manualText="MY PRIVATE MANUAL TEXT",shown="",lastNotificationApp="",lastButton="",lastEvent="",redAlertLabel="",greenAlertLabel="";
 boolean access;Set<String> pending;Prefs prefs=new Prefs();
 static class Prefs {boolean enabled=true,legacyAppOnly=false;boolean getBoolean(String k,boolean f){if(k.equals("notification_app_only"))throw new AssertionError("Obsolete preference read");return enabled;}String getString(String k,String f){return f;}}
 boolean isReady(){return ready;}boolean normalControlsAvailable(){return ready&&normal;}boolean notificationsEnabled(){return prefs.getBoolean("notifications",false);}
 void setUnreadIndicators(int g,int r,boolean c,String gl,String rl){setUnreadIndicators(g,r,c,gl,rl,null);}
 void setUnreadIndicators(int g,int r,boolean c,String gl,String rl,Set<String> keys){green=g;red=r;access=c;greenAlertLabel=gl;redAlertLabel=rl;pending=keys;}
 void startText(String text,boolean scroll,boolean pause,int pos){shown=text;scrolling=scroll;paused=pause;position=pos;starts++;}
 void sendDisplay(String text,Object done){shown=text;}void changed(){updates++;}boolean buttonLocked(){return false;}
 String getButtonAction(String k){return "notification";}int getPauseMs(){return 250;}void setPauseMs(int x){}void sendText(String x,boolean y){}void blinkLed(String x,int y,int z){}void sendMediaKey(int k,String s){}
'''+methods+'''
 void shortcut(){button("single");}void restore(){restoreManual();}}
''',
'com/bako/ringlab/NotificationPrivacyCheck.java':'''package com.bako.ringlab;
import android.app.Notification;import android.service.notification.*;
public class NotificationPrivacyCheck {
 static int checks;static void check(boolean v,String why){checks++;if(!v)throw new AssertionError(why);}
 static StatusBarNotification note(String pkg,String key,long time,String category,int flags){Notification n=new Notification();n.category=category;n.flags=flags;return new StatusBarNotification(pkg,key,time,n);}
 static void active(StatusBarNotification... items){NotificationListenerService.active=items;NotificationBridge.syncIndicators();}
 static void output(RingService s,String expected){check(s.shown.equals(expected),"expected "+expected+", got "+s.shown);for(String frame:Protocol.windows(s.shown)){check(Protocol.valid(Protocol.text(frame)),"valid five-char output");}}
 public static void main(String[] args){
  RingService s=new RingService();RingService.running=s;NotificationBridge listener=new NotificationBridge();listener.onListenerConnected();
  check(!s.prefs.legacyAppOnly,"old app-only=false fixture");s.paused=true;s.position=4;s.preview="MANUA";
  StatusBarNotification chat=note("chat.app","chat",10,"msg",0);active(chat);listener.onNotificationPosted(chat);output(s,"TELEGRAM");
  check(s.lastNotificationApp.equals("TELEGRAM")&&s.notificationStream,"app-only history");check(s.green==1&&s.red==0&&s.pending.size()==1,"unread/pending preserved");
  check(s.manualText.equals("MY PRIVATE MANUAL TEXT")&&s.manualPaused&&s.manualPosition==4,"manual state saved");
  int starts=s.starts;listener.onNotificationPosted(chat);check(s.starts==starts,"duplicate suppressed");chat.time++;listener.onNotificationPosted(chat);check(s.starts==starts+1,"new timestamp forwarded");
  s.restore();check(!s.notificationStream&&s.shown.equals("MANUA")&&s.position==4&&s.paused,"manual restore preserved");check(chat.notification.extras.contentReads==0,"no private extras read");
  s.prefs.enabled=false;StatusBarNotification call=note("phone.app","call",20,"missed_call",0),protect=note(Protocol.PROTECT_PACKAGE,"protect",30,"alarm",0);active(chat,call,protect);
  starts=s.starts;listener.onNotificationPosted(protect);check(s.starts==starts,"forwarding off preserved");check(s.green==1&&s.red==2,"unread colors preserved");s.shortcut();output(s,"PROTECT+");
  active(chat,call);s.shortcut();output(s,"PHONE");active(chat);s.shortcut();output(s,"TELEGRAM");active();s.shortcut();output(s,"TELEGRAM");
  check(s.lastNotificationApp.equals("TELEGRAM"),"fallback stores app only");check(call.notification.extras.contentReads==0&&protect.notification.extras.contentReads==0,"shortcut never reads private extras");
  s.prefs.enabled=true;StatusBarNotification missing=note("missing.pkg","missing",40,"msg",0);active(missing);listener.onNotificationPosted(missing);output(s,"MISSING.PKG");check(missing.notification.extras.contentReads==0,"label fallback uses package only");
  StatusBarNotification noExtras=note("chat.app","noextras",45,"msg",0);noExtras.notification.extras=null;active(noExtras);listener.onNotificationPosted(noExtras);output(s,"TELEGRAM");
  StatusBarNotification styled=note("chat.app","styled",46,null,0);styled.notification.extras.messaging=true;active(styled);listener.onNotificationPosted(styled);output(s,"TELEGRAM");check(s.green==1,"MessagingStyle classification retained without content reads");
  starts=s.starts;for(int flags:new int[]{Notification.FLAG_ONGOING_EVENT,Notification.FLAG_GROUP_SUMMARY})listener.onNotificationPosted(note("chat.app","skip",50,"msg",flags));
  listener.onNotificationPosted(note("com.bako.ringlab","self",50,"msg",0));check(s.starts==starts,"own/ongoing/summary filters preserved");
  s.ready=false;listener.onNotificationPosted(chat);check(s.starts==starts,"disconnected guard");s.ready=true;s.normal=false;listener.onNotificationPosted(note("chat.app","blocked",51,"msg",0));check(s.starts==starts,"normal-control guard");s.normal=true;
  active();listener.onNotificationRemoved(missing);check(s.green==0&&s.red==0,"removal recount");listener.onListenerDisconnected();check(!s.access&&s.green==0&&s.red==0,"disconnect clears indicators");
  System.out.println("Notification privacy PASS: "+checks+" checks; actual listener/service/shortcut, poisoned extras, old preference, app labels, counts, output guards and manual restore.");
 }}'''
}
with tempfile.TemporaryDirectory(prefix='pwnring-notification-',dir='/tmp') as directory:
 d=Path(directory)
 for relative,source in files.items():
  p=d/relative;p.parent.mkdir(parents=True,exist_ok=True);p.write_text(source)
 subprocess.run(['javac','--release','8','-d',str(d),str(SRC/'Protocol.java'),str(SRC/'NotificationWindow.java'),str(SRC/'NotificationBridge.java'),*[str(d/p) for p in files]],check=True,timeout=30)
 subprocess.run(['java','-cp',str(d),'com.bako.ringlab.NotificationPrivacyCheck'],check=True,timeout=30)
