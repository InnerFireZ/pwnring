#!/usr/bin/env python3
"""Opt-in training records dense local preview events until explicitly stopped."""
from pathlib import Path
import re,subprocess,tempfile
ROOT=Path(__file__).resolve().parents[1]
activity=(ROOT/'src/com/bako/ringlab/MainActivity.java').read_text()
body=re.search(r'public boolean dispatchTouchEvent\(MotionEvent event\) \{([^}]+)\}',activity).group(1)
assert re.sub(r'\s+','',body)=='if(preview!=null)preview.traceActivityTouch(event);returnsuper.dispatchTouchEvent(event);'
assert 'preview.setTouchTraining(getIntent().getBooleanExtra("pwnring_touch_training",false));' in activity
preview=(ROOT/'src/com/bako/ringlab/RingPreview.java').read_text()
for word in ['show_touches','pointer_location','getPixel','getBitmap','Settings.']:
    assert word not in preview and word not in (ROOT/'src/com/bako/ringlab/PlacementPulse.java').read_text()
trace=ROOT/'src/com/bako/ringlab/PreviewTouchTrace.java'
with tempfile.TemporaryDirectory(prefix='pwnring-trace-',dir='/tmp') as directory:
    d=Path(directory)
    files={
'android/os/SystemClock.java':'''package android.os;public class SystemClock {public static long now;public static long uptimeMillis(){return now;}}''',
'android/util/Log.java':'''package android.util;import java.util.*;public class Log {public static List<String> lines=new ArrayList<>();public static int d(String tag,String text){if(!tag.equals("PWNRingTouch"))throw new AssertionError();lines.add(text);return 0;}}''',
'android/view/MotionEvent.java':'''package android.view;public class MotionEvent {
 public static final int ACTION_DOWN=0,ACTION_UP=1,ACTION_MOVE=2,ACTION_CANCEL=3,ACTION_POINTER_DOWN=5,ACTION_POINTER_UP=6;
 public final int action;public final float[] points;public MotionEvent(int action,float...points){this.action=action;this.points=points;}
 public int getActionMasked(){return action;}public int getActionIndex(){return 0;}public int getPointerCount(){return points.length/2;}
 public float getX(int i){return points[2*i];}public float getY(int i){return points[2*i+1];}public int getPointerId(int i){return i;}
 public long getEventTime(){return 123;}public int getDeviceId(){return 7;}public int getSource(){return 4098;}
 public long getDownTime(){return 100;}public int getFlags(){return 32;}
 public float getTouchMajor(int i){return 4.5f;}public float getTouchMinor(int i){return 3;}public float getPressure(int i){return .7f;}
}''',
'com/bako/ringlab/RingPreview.java':'''package com.bako.ringlab;class RingPreview {
 int x=50,y=500;boolean shown=true;String state="latched=false";
 void getLocationInWindow(int[] out){out[0]=x;out[1]=y;}boolean isShown(){return shown;}
 int getWidth(){return 360;}int getHeight(){return 222;}String touchDiagnosticState(){return state;}
 static boolean insidePlacementArea(float x,float y,float w,float h){return PlacementPulse.insideBox(x,y,w/2,h/2,99*Math.min(w/360,h/222));}
}''',
'com/bako/ringlab/PreviewTouchTraceTest.java':'''package com.bako.ringlab;
import android.view.MotionEvent;import android.util.Log;import android.os.SystemClock;
public class PreviewTouchTraceTest {
 static int checks;static void check(boolean b){checks++;if(!b)throw new AssertionError("check "+checks);}
 public static void main(String[] args){
  SystemClock.now=0;RingPreview v=new RingPreview();PreviewTouchTrace t=new PreviewTouchTrace();
  t.activity(new MotionEvent(0,230,611),v);check(Log.lines.isEmpty());t.setRecording(true);
  t.activity(new MotionEvent(0,20,20),v);check(Log.lines.isEmpty());
  MotionEvent e=new MotionEvent(0,122,504,338,504,338,718);float[] old=e.points.clone();t.activity(e,v);
  check(Log.lines.size()==1&&Log.lines.get(0).contains("eligible=3")&&Log.lines.get(0).contains("local=0:72,4;1:288,4;2:288,218"));
  check(e.action==0&&java.util.Arrays.equals(e.points,old));
  check(Log.lines.get(0).contains("downTime=100 flags=32")&&Log.lines.get(0).contains("axes=0:4.5,3.0,0.7"));
  v.state="latched=true";t.view(new MotionEvent(0,72,4,288,4,288,218),v,true);
  check(Log.lines.size()==2&&Log.lines.get(1).contains("eligible=3")&&Log.lines.get(1).contains("triggered=true"));
  v.y=100;t.activity(new MotionEvent(2,122,104,338,104,338,318),v);
  check(Log.lines.get(2).contains("local=0:72,4;1:288,4;2:288,218"));
  t.activity(new MotionEvent(2,122,104,338,104,338,318),v);check(Log.lines.size()==4);
  t.activity(new MotionEvent(6,122,104,338,104,338,318),v);check(Log.lines.get(4).contains("eligible=2"));
  t.activity(new MotionEvent(3,122,104,338,104,338,318),v);check(Log.lines.get(5).contains("eligible=0"));
  t.activity(new MotionEvent(0,5,5),v);check(Log.lines.size()==6);
  t.activity(new MotionEvent(2,5,5),v);check(Log.lines.size()==6);
  Log.lines.clear();SystemClock.now=0;t=new PreviewTouchTrace();t.setRecording(true);for(int i=0;i<600;i++)t.activity(new MotionEvent(2,230,211),v);check(Log.lines.size()==600);
  SystemClock.now=600000;t.activity(new MotionEvent(2,230,211),v);check(Log.lines.size()==601);
  t.setRecording(false);t.activity(new MotionEvent(0,230,211),v);check(Log.lines.size()==601);
  Log.lines.clear();t.setRecording(true);v.shown=false;t.activity(new MotionEvent(0,230,211),v);check(Log.lines.isEmpty());
  System.out.println("Preview touch trace PASS: "+checks+" checks; opt-in, dense motion/axes, explicit stop, scope, no mutation, pointerUP/CANCEL; no time/line cutoff.");
 }
}'''}
    for path,text in files.items():
        p=d/path;p.parent.mkdir(parents=True,exist_ok=True);p.write_text(text)
    subprocess.run(['javac','--release','8','-d',str(d),str(trace),str(ROOT/'src/com/bako/ringlab/PlacementPulse.java'),*[str(d/p) for p in files]],check=True,timeout=30)
    subprocess.run(['java','-cp',str(d),'com.bako.ringlab.PreviewTouchTraceTest'],check=True,timeout=30)
