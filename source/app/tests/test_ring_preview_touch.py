#!/usr/bin/env python3
"""Exercise actual preview controller methods with view/timer/animator doubles."""
from pathlib import Path
import re
import subprocess
import tempfile
ROOT=Path(__file__).resolve().parents[1]
source=(ROOT/'src/com/bako/ringlab/RingPreview.java').read_text()
def method(name):
    start=re.search(r'(?m)^    (?:@Override )?(?:public|protected|private|static)[^\n]*\b'+name+r'\(',source).start()
    end=source.index('{',start)+1;depth=1
    while depth:
        depth+=(source[end]=='{')-(source[end]=='}');end+=1
    return source[start:end]
constant=next(line for line in source.splitlines() if 'private static final float RING_RADIUS' in line)
exit_field=next(line for line in source.splitlines() if 'private final Runnable exitCheck=' in line)
# Recognition is phone-local and sends no HID upload traffic; the placement hook is the
# single sanctioned side channel (ring boot text), fired once per recognized placement.
assert 'PlacementListener' not in source and 'notifyPlacement' not in source
main=(ROOT/'src/com/bako/ringlab/MainActivity.java').read_text()
service=(ROOT/'src/com/bako/ringlab/RingService.java').read_text()
assert 'setPlacementListener' not in main and 'placementRecognized(' not in service
assert not (ROOT/'src/com/bako/ringlab/PlacementController.java').exists()
assert 'boolean placement(' not in (ROOT/'src/com/bako/ringlab/HidTransfer.java').read_text()
methods='\n'.join(method(name) for name in ['ringScale','insidePlacementArea','onTouchEvent','performClick','onWindowFocusChanged','onDetachedFromWindow','lcdFrame','setFrame','updateDisplayDescription','updatePlacement','startLoadingPulse','startBootFlash','confirmLift','loadingFrame','cancelPlacement','hasLocalTextPreview','playTextPreview','clearTextPreview','showLocalTextFrame'])
assert 'float scale = ringScale(getWidth(), getHeight());' in source
assert 'oval.set(-RING_RADIUS, -RING_RADIUS, RING_RADIUS, RING_RADIUS);' in source
java=r'''
import com.bako.ringlab.PlacementPulse;
import com.bako.ringlab.Protocol;
import java.util.*;
class SystemClock {static long now;static long uptimeMillis(){return now;}}
class MotionEvent {
 static final int ACTION_DOWN=0,ACTION_UP=1,ACTION_MOVE=2,ACTION_CANCEL=3,ACTION_POINTER_DOWN=5,ACTION_POINTER_UP=6;
 final int action;final float[] points;
 MotionEvent(int action,float...points){this.action=action;this.points=points;}
 int getActionMasked(){return action;}int getActionIndex(){return 0;}int getPointerCount(){return points.length/2;}
 float getX(){return getX(0);}float getY(){return getY(0);}float getX(int i){return points[i*2];}float getY(int i){return points[i*2+1];}
}
class PreviewTouchTrace {void view(MotionEvent event,Object preview,boolean triggered){}}
class RingPatternModel {boolean matched;boolean observe(MotionEvent event,float cx,float cy,float radius){return matched;}void reset(){matched=false;}}
class Parent {boolean locked;void requestDisallowInterceptTouchEvent(boolean value){locked=value;}}
class Animation {boolean cancelled;void cancel(){cancelled=true;}}
class FakeView {
 PreviewTouchTrace touchTrace=new PreviewTouchTrace();Parent parent=new Parent();boolean connected,accessoryPreview,placementRecognized,exiting,liftPending,candidatePresent,bootText,lcdBlanked;Runnable bootOff,blankOff,loadTick,placementAction;int lastStamp;
 String frame="",description="";int clicks,entries,exits;float loadingProgress;
 PlacementPulse placement=new PlacementPulse();Animation loading;Map<Runnable,Long> timers=new HashMap<>();
 RingPatternModel pattern=new RingPatternModel();boolean patternEnabled,patternMatched;
 FakeView(){SystemClock.now=0;}
 protected void setContentDescription(CharSequence value){description=value.toString();}
 protected void removeCallbacks(Runnable action){timers.remove(action);}
 protected boolean postDelayed(Runnable action,long delay){timers.put(action,SystemClock.now+delay);return true;}
 protected boolean post(Runnable action){return postDelayed(action,0);}
 protected void invalidate(){}
 protected void animateLoading(boolean exit){if(loading!=null)loading.cancel();loading=new Animation();exiting=exit;loadingProgress=0;if(exit)exits++;else entries++;}
 void time(long value){SystemClock.now=value;runDue();}
 void runDue(){for(int i=0;i<20;i++){Runnable next=null;long at=Long.MAX_VALUE;for(Map.Entry<Runnable,Long> e:timers.entrySet())if(e.getValue()<=SystemClock.now&&e.getValue()<at){next=e.getKey();at=e.getValue();}if(next==null)return;timers.remove(next);next.run();}throw new AssertionError("timer loop");}
 int getWidth(){return 360;}int getHeight(){return 222;}Parent getParent(){return parent;}
 public boolean onTouchEvent(MotionEvent event){return false;}public boolean performClick(){clicks++;return true;}
 public void onWindowFocusChanged(boolean focused){}protected void onDetachedFromWindow(){}
}
public final class RingPreviewTouchCheck extends FakeView {
 private boolean touchCaptured;
 private String localTextFrame="";
 private Runnable localTextScroll;
'''+constant+'\n'+exit_field+'\n'+methods+r'''
 static int checks;static final float[] THREE={175,108,180,111,185,114};
 static void check(boolean value){checks++;if(!value)throw new AssertionError("check "+checks);}
 boolean event(int action,float...points){return onTouchEvent(new MotionEvent(action,points));}
 public static void main(String[]args){
  check(insidePlacementArea(72,4,360,222));check(insidePlacementArea(288,218,360,222));check(!insidePlacementArea(289,218,360,222));
  check(insidePlacementArea(180,111,360,222));check(insidePlacementArea(288.9f,111,360,222));check(!insidePlacementArea(288.91f,111,360,222));
  check(insidePlacementArea(577.8f,222,720,444));check(!insidePlacementArea(577.81f,222,720,444));
  check(insidePlacementArea(234.45f,55.5f,360,111));check(!insidePlacementArea(234.46f,55.5f,360,111));
  check(insidePlacementArea(144.45f,222,180,444));check(!insidePlacementArea(144.46f,222,180,444));
  check(!insidePlacementArea(0,0,0,0));check(!insidePlacementArea(Float.NaN,111,360,222));
  check(lcdFrame(false,false,false,"HELLO").isEmpty());check(lcdFrame(false,false,true,"HELLO").equals("HELLO"));
  check(lcdFrame(true,false,false,"").equals("1337"));check(lcdFrame(true,false,true,"HELLO").equals("1337"));
  check(lcdFrame(false,true,true,"HELLO").isEmpty());check(lcdFrame(false,false,true,null).isEmpty());
  check(lcdFrame(false,false,true,"     ").equals("     "));
  // Preview auto-off: the newest send relights even identical text after 5 s; a plain refresh with the
  // same write stamp must not keep the view lit.
  RingPreviewTouchCheck auto=new RingPreviewTouchCheck();auto.connected=true;
  auto.setFrame("HELLO",true,1);check(!auto.lcdBlanked&&auto.description.equals("Ring display: HELLO")&&auto.timers.size()==1);
  auto.setFrame("HELLO",true,1);auto.time(5001);check(auto.lcdBlanked&&auto.timers.isEmpty());
  auto.setFrame("HELLO",true,2);check(!auto.lcdBlanked&&auto.description.equals("Ring display: HELLO")&&auto.timers.size()==1);
  auto.time(10001);check(auto.lcdBlanked&&auto.timers.isEmpty());
  auto.setFrame("HELLO",true,2);check(auto.lcdBlanked&&auto.timers.size()==1);
  auto.time(15001);check(auto.lcdBlanked&&auto.timers.isEmpty());
  RingPreviewTouchCheck accessory=new RingPreviewTouchCheck();accessory.connected=true;accessory.accessoryPreview=true;accessory.placementRecognized=true;accessory.frame="HELLO";accessory.updateDisplayDescription();
  check(accessory.description.equals("Ring display: HELLO"));
  // boot flourish: placement lights "1337" for 1.5 s, then the preview goes dark again
  RingPreviewTouchCheck boot=new RingPreviewTouchCheck();boot.patternEnabled=true;boot.pattern.matched=true;
  check(boot.event(0,180,111)&&boot.bootText&&boot.description.equals("Placement preview: 1337."));
  boot.time(4999);check(boot.bootText&&boot.description.equals("Placement preview: 1337."));
  boot.time(5001);check(!boot.bootText&&boot.bootOff==null&&boot.description.equals("Ring display. Disconnected."));
  boot.onDetachedFromWindow();
  // Single touch on the ring preview is the place gesture on every phone: overlays play, "1337" holds 5 s.
  RingPreviewTouchCheck tap=new RingPreviewTouchCheck();
  check(tap.event(0,180,111)&&tap.entries==1&&tap.placementRecognized&&tap.bootText&&!tap.loading.cancelled);
  tap.time(5001);check(!tap.bootText&&tap.bootOff==null&&tap.entries==1&&tap.description.equals("Ring display. Disconnected."));
  tap.onDetachedFromWindow();
  // The placement hook is the one sanctioned side channel: fires once per recognition, never on
  // focus loss or detach, and stops once the 5 s boot flash has expired.
  RingPreviewTouchCheck hooked=new RingPreviewTouchCheck();final int[] placeHits={0};hooked.placementAction=()->placeHits[0]++;
  check(hooked.event(0,180,111)&&placeHits[0]==1&&hooked.placementRecognized&&hooked.bootText);
  hooked.time(5001);check(placeHits[0]==1&&!hooked.bootText);
  hooked.onWindowFocusChanged(false);hooked.onDetachedFromWindow();check(placeHits[0]==1);
  RingPreviewTouchCheck text=new RingPreviewTouchCheck();
  text.playTextPreview("hello world",true,100);
  check(!text.connected&&text.description.equals("Phone preview: HELLO"));
  text.time(100);check(text.description.equals("Phone preview: ELLO "));
  text.playTextPreview("second",false,100);text.time(1000);
  check(text.description.equals("Phone preview: SECON")&&text.timers.isEmpty());
  text.playTextPreview("hello world",true,100);text.onDetachedFromWindow();
  check(!text.hasLocalTextPreview()&&text.timers.isEmpty());
  // Actual learned recognition/lift/focus methods alongside the actual HID transport.
  HidTransferTest.Fake wire=new HidTransferTest.Fake();wire.connect();wire.wire.clear();
  int budget=wire.controller.getRemainingTokens();
  RingPreviewTouchCheck phone=new RingPreviewTouchCheck();phone.patternEnabled=true;phone.pattern.matched=true;
  phone.event(0,180,111);check(phone.entries==1&&phone.placementRecognized&&phone.description.equals("Placement preview: 1337."));
  phone.time(10);phone.event(1,180,111);phone.time(510);phone.loadingFrame(1);phone.runDue();
  check(phone.exits==1&&!phone.placementRecognized);phone.onWindowFocusChanged(false);phone.onDetachedFromWindow();phone.time(30000);
  check(wire.wire.isEmpty()&&wire.controller.getRemainingTokens()==budget&&wire.activeTimers.isEmpty());
  check(wire.controller.upload(HidTransferTest.profile(1)));wire.drain();
  check(wire.controller.getCompletedOperation()==com.bako.ringlab.HidTransfer.COMMIT);
  check(wire.controller.enter(com.bako.ringlab.HidTransfer.SEPARATE_HOST));wire.drain();
  check(wire.controller.getEnteredTarget()==com.bako.ringlab.HidTransfer.SEPARATE_HOST);
  check(wire.controller.cancelExecution());wire.drain();check(wire.controller.exitMode());wire.drain();
  for(byte[] request:wire.wire)check((request[2]&255)!=9);
  RingPreviewTouchCheck margin=new RingPreviewTouchCheck();check(margin.event(0,285,111)&&margin.parent.locked);check(margin.event(1,285,111)&&!margin.parent.locked);
  RingPreviewTouchCheck outside=new RingPreviewTouchCheck();check(outside.event(0,290,111)&&!outside.parent.locked);check(outside.event(2,300,100)&&!outside.parent.locked);check(outside.event(1,300,100)&&outside.entries==0&&outside.clicks==0);
  RingPreviewTouchCheck enter=new RingPreviewTouchCheck();check(enter.event(0,290,111)&&!enter.parent.locked);check(enter.event(5,290,111,175,108,180,111,185,114));check(enter.entries==1&&enter.placementRecognized&&enter.parent.locked);
  RingPreviewTouchCheck parentOwns=new RingPreviewTouchCheck();check(parentOwns.event(0,290,111));check(parentOwns.event(3,290,111));check(!parentOwns.event(2,THREE)&&parentOwns.entries==0&&parentOwns.timers.isEmpty());
  RingPreviewTouchCheck pair=new RingPreviewTouchCheck();check(pair.event(0,135,111,225,111)&&pair.entries==1&&pair.placementRecognized);pair.time(10000);check(!pair.bootText&&pair.parent.locked);pair.event(2,72,4,288,218);pair.time(10001);check(pair.entries==1);
  RingPreviewTouchCheck corners=new RingPreviewTouchCheck();check(corners.event(0,72,4,288,4,288,218));check(corners.entries==1&&corners.parent.locked);
  RingPreviewTouchCheck mixed=new RingPreviewTouchCheck();check(mixed.event(0,175,108,180,111,290,111)&&mixed.entries==1&&mixed.parent.locked);mixed.time(1000);check(mixed.entries==1);
  RingPreviewTouchCheck beyond=new RingPreviewTouchCheck();beyond.event(0,290,1,300,111,290,221);beyond.time(1000);check(beyond.entries==0&&!beyond.parent.locked);
'''
java+=r'''
  RingPreviewTouchCheck grace=new RingPreviewTouchCheck();grace.event(0,THREE);grace.loadingFrame(.2f);grace.time(100);grace.event(1,THREE);grace.time(599);
  check(grace.placementRecognized&&grace.exits==0);grace.event(0,THREE);grace.time(600);check(grace.entries==1&&grace.exits==0&&!grace.liftPending&&grace.loadingProgress==.2f);
  RingPreviewTouchCheck whole=new RingPreviewTouchCheck();whole.connected=true;whole.frame="HELLO";whole.event(0,THREE);whole.loadingFrame(.2f);whole.time(100);whole.event(1,THREE);whole.time(600);
  check(whole.liftPending&&whole.placementRecognized&&whole.exits==0&&whole.entries==1);whole.loadingFrame(.9f);check(whole.exits==0);whole.time(2000);whole.loadingFrame(1);whole.runDue();
  check(whole.exits==1&&!whole.placementRecognized&&whole.description.equals("Placement preview: 1337."));// 5 s boot flash keeps "1337" on the preview past the lift
  RingPreviewTouchCheck returns=new RingPreviewTouchCheck();returns.event(0,THREE);returns.loadingFrame(.2f);returns.time(100);returns.event(1,THREE);returns.time(600);check(returns.liftPending);
  returns.time(700);returns.event(0,THREE);check(returns.entries==1&&!returns.liftPending&&returns.loadingProgress==.2f);returns.loadingFrame(1);returns.runDue();check(returns.exits==0&&returns.placementRecognized);
  RingPreviewTouchCheck jitter=new RingPreviewTouchCheck();jitter.event(0,THREE);jitter.time(20);jitter.event(2,180,111);jitter.time(40);jitter.event(2,135,111,225,111);jitter.time(60);jitter.event(2,THREE);
  check(jitter.entries==1&&!jitter.loading.cancelled&&jitter.placementRecognized);
  RingPreviewTouchCheck cancel=new RingPreviewTouchCheck();cancel.event(0,THREE);cancel.event(3,THREE);check(!cancel.placementRecognized&&!cancel.liftPending&&cancel.timers.isEmpty());check(!cancel.event(2,THREE));
  RingPreviewTouchCheck focus=new RingPreviewTouchCheck();focus.event(0,THREE);focus.event(1,THREE);focus.onWindowFocusChanged(false);focus.time(3000);check(!focus.placementRecognized&&!focus.liftPending&&focus.timers.isEmpty()&&focus.exits==0&&focus.loadingProgress==0);
  RingPreviewTouchCheck detach=new RingPreviewTouchCheck();detach.event(0,THREE);detach.event(1,THREE);detach.onDetachedFromWindow();detach.time(3000);check(!detach.placementRecognized&&detach.exits==0&&detach.timers.isEmpty());
  RingPreviewTouchCheck edgeLoss=new RingPreviewTouchCheck();edgeLoss.event(0,THREE);edgeLoss.event(2,290,111);edgeLoss.time(500);check(edgeLoss.liftPending&&edgeLoss.placementRecognized);edgeLoss.loadingFrame(1);edgeLoss.runDue();check(edgeLoss.exits==1&&!edgeLoss.parent.locked);
  RingPreviewTouchCheck learned=new RingPreviewTouchCheck();learned.patternEnabled=true;learned.pattern.matched=true;learned.event(0,180,111);
  check(learned.entries==1&&learned.placementRecognized);learned.time(10);learned.event(3,180,111);learned.time(510);
  check(learned.liftPending&&learned.placementRecognized&&!learned.loading.cancelled);learned.loadingFrame(1);learned.runDue();check(learned.exits==1&&!learned.placementRecognized);
  RingPreviewTouchCheck learnedFocus=new RingPreviewTouchCheck();learnedFocus.patternEnabled=true;learnedFocus.pattern.matched=true;learnedFocus.event(0,180,111);learnedFocus.onWindowFocusChanged(false);
  check(!learnedFocus.placementRecognized&&!learnedFocus.pattern.matched&&learnedFocus.timers.isEmpty());
  System.out.println("Ring preview controller PASS: "+checks+" checks; margin, outside-start delivery/scrolling, strict3 box activation, two-contact rejection,499ms return,500ms lift, full-entry latch, cancellation cleanup; learned recognition sends no traffic; explicit HID upload/enter/cancel/exit retained.");
 }
}
'''
with tempfile.TemporaryDirectory(prefix='pwnring-touch-',dir='/tmp') as directory:
    build=Path(directory);test=build/'RingPreviewTouchCheck.java';test.write_text(java)
    subprocess.run(['javac','--release','8','-d',str(build),str(test),str(ROOT/'src/com/bako/ringlab/Protocol.java'),str(ROOT/'src/com/bako/ringlab/PlacementPulse.java'),str(ROOT/'src/com/bako/ringlab/HidScript.java'),str(ROOT/'src/com/bako/ringlab/HidTransfer.java'),str(ROOT/'tests/HidTransferTest.java')],check=True,timeout=30)
    subprocess.run(['java','-cp',str(build),'RingPreviewTouchCheck'],check=True,timeout=30)
