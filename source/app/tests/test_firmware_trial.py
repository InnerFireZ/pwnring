#!/usr/bin/env python3
"""Withdrawn incident package cannot enter either engine path, catalog or actual install UI."""
from pathlib import Path
import hashlib,json,subprocess,tempfile
ROOT=Path(__file__).resolve().parents[1];SRC=ROOT/'src/com/bako/ringlab'
activity=(SRC/'FirmwareActivity.java').read_text()
def extract(signature):
 start=activity.index(signature);end=activity.index('{',start)+1;depth=1
 while depth:depth+=(activity[end]=='{')-(activity[end]=='}');end+=1
 return activity[start:end]
methods='\n'.join(extract(s) for s in ['private void selectCatalogTarget()','private boolean candidateReady()','private FirmwareImage.Release installRelease()','private void confirmInstallation()'])
java=r'''package com.bako.ringlab;
import java.util.*;import java.io.*;import java.nio.file.*;
class AlertDialog {
 interface Click{void run(Object dialog,int which);}String title,details;Click yes,no;boolean shown;
 void setCanceledOnTouchOutside(boolean value){TrialCheck.check(!value,"no outside dismiss");}void setOnCancelListener(java.util.function.Consumer<Object> c){}void show(){shown=true;}
 static class Builder{AlertDialog d=new AlertDialog();Builder(Object context){}Builder setTitle(String s){d.title=s;return this;}Builder setMessage(String s){d.details=s;return this;}Builder setNegativeButton(String s,Click c){d.no=c;return this;}Builder setPositiveButton(String s,Click c){d.yes=c;return this;}AlertDialog create(){return d;}}
}
class WindowManager {static class LayoutParams{static final int FLAG_KEEP_SCREEN_ON=128;}}
class Window {int flags;void addFlags(int f){flags|=f;}}
public class TrialCheck {
 static final String ADDR="XX:XX:XX:XX:XX:XX",HW="RT11C_V1.0",FROM="RT11C_1.00.12_250610",TO="RT11C_1.04.01_251215";
 static int checks;static Path assets;static byte[] original;
 static void check(boolean b,String why){checks++;if(!b)throw new AssertionError(why);}
 static class Write {byte[] b;Runnable accepted;Write(byte[] b,Runnable a){this.b=b.clone();accepted=a;}}
 static FirmwareTransfer.Preflight p(String addr,String hw,String from,int battery,long at,long session,boolean ready){return new FirmwareTransfer.Preflight(addr,hw,from,battery,at,session,244,ready,ready,ready);}
 static class Port implements FirmwareTransfer.Port {
  FirmwareTransfer.Preflight current=p(ADDR,HW,FROM,80,1000,1,true);long now=1000;List<Write>writes=new ArrayList<>();List<Runnable>timers=new ArrayList<>();ArrayDeque<Runnable>immediate=new ArrayDeque<>();int cursor;
  FirmwareTransfer engine=new FirmwareTransfer(this);
  public void send(byte[] b,boolean response,Runnable a){check(response&&b.length<=20,"all trial fragments are <=20B WRITE_REQUEST");writes.add(new Write(b,a));}
  public void schedule(Runnable a,long delay){if(delay==0)immediate.add(a);else timers.add(a);}public void cancel(Runnable a){timers.remove(a);immediate.remove(a);}public FirmwareTransfer.Preflight currentPreflight(){return current;}public long nowMs(){return now;}public void changed(){}
  byte[] frame(){ByteArrayOutputStream b=new ByteArrayOutputStream();int budget=100;while(cursor<writes.size()){check(budget-->0,"bounded frame");Write w=writes.get(cursor++);b.write(w.b,0,w.b.length);w.accepted.run();while(!immediate.isEmpty())immediate.remove().run();}byte[] f=b.toByteArray();check(f.length>=6&&f.length==6+FirmwareImage.u16(f,2),"exact frame");return f;}
 }
 FirmwareCatalog.Entry target;FirmwareImage reference,image;FirmwareTransfer transfer;String address=ADDR,hardware=HW,firmware=FROM,betaTargetVersion="RT11C_1.04.28_261130",message="";Object gatt=new Object();boolean destroyed,batteryCheck=true;int battery=80,aborts;enum Step{NONE,CONFIRM}Step step=Step.CONFIRM;AlertDialog confirmation;Window window=new Window();Port port=new Port();
 TrialCheck(){transfer=port.engine;}FirmwareCatalog.Assets getAssets(){return name->Files.newInputStream(assets.resolve(name));}void beginOwnerProbe(FirmwareImage selected){if(!transfer.hasExternalBenchPowerAttestation(selected))throw new IllegalStateException();ownerProbes++;}int ownerProbes;boolean isFinishing(){return false;}void refresh(){}Window getWindow(){return window;}void abort(String s){aborts++;message=s;step=Step.NONE;}
'''+methods+r'''
 static FirmwareImage exact()throws Exception{return FirmwareImage.parse(original);}
 static void rejectStart(FirmwareTransfer.Preflight pf)throws Exception{Port f=new Port();f.current=pf;check(!f.engine.startExperimental(exact(),true)&&f.writes.isEmpty()&&!f.engine.flashStarted(),"trial preflight refuses without writes");}
 /** Test-only synthetic release: private reflection, never a production authorization. */
 static Port syntheticEngine()throws Exception {
  Port p=new Port();FirmwareImage image=exact();
  java.lang.reflect.Constructor<?> c=FirmwareImage.Release.class.getDeclaredConstructors()[0];c.setAccessible(true);
  Object release=c.newInstance(image.sha256,image.hardware,FROM,image.version,20,false);
  for(Object[] pair:new Object[][]{{"initial",p.current},{"image",image},{"bytes",image.bytes()},{"release",release},{"state",FirmwareTransfer.State.TRANSFERRING},{"flashStarted",true}}){java.lang.reflect.Field f=FirmwareTransfer.class.getDeclaredField((String)pair[0]);f.setAccessible(true);f.set(p.engine,pair[1]);}
  java.lang.reflect.Method request=FirmwareTransfer.class.getDeclaredMethod("request",int.class,byte[].class);request.setAccessible(true);request.invoke(p.engine,1,new byte[0]);return p;
 }
 public static void main(String[]args)throws Exception{
  assets=Paths.get(args[0]);original=Files.readAllBytes(assets.resolve("firmware/trial/EXPERIMENTAL_FIRST_BOOT_"+TO+".bin"));FirmwareImage image=exact();
  check(image.sha256.equals("4b48425aedeefab99c453fdc7a60f2f938ded86c24854da8b801d327930ef6f9")&&original.length==42648,"exact withdrawn evidence bytes unchanged");
  FirmwareImage.Release current=FirmwareImage.experimentalFor(ADDR,HW,FROM);
  check(!image.isExperimentalFor(ADDR,HW,FROM)&&!image.isApprovedFor(ADDR,HW,FROM)&&current!=null&&!current.targetVersion.equals(image.version)&&!current.sha256.equals(image.sha256),"withdrawn image cannot match current exact beta route");
  for(boolean confirmed:new boolean[]{false,true}){
   Port p=new Port();check(!p.engine.startExperimental(image,confirmed)&&p.writes.isEmpty()&&!p.engine.flashStarted(),"withdrawn experimental start sends zero commands");
   p=new Port();check(!p.engine.start(image,confirmed)&&p.writes.isEmpty()&&!p.engine.flashStarted(),"withdrawn normal start sends zero commands");
  }
  FirmwareCatalog.Entry e=FirmwareCatalog.forHardware(HW);
  check(e.experimentalAvailable(ADDR,FROM)&&!e.candidateAvailable(FROM),"catalog offers only a different exact beta image");
  FirmwareCatalog.Assets forbidden=name->{throw new AssertionError("normal release asset must never be opened");};
  check(e.loadCandidate(forbidden,FROM)==null,"normal release remains blocked before asset access");
  TrialCheck ui=new TrialCheck();ui.selectCatalogTarget();check(!ui.candidateReady()&&ui.image==null&&ui.installRelease()==null,"actual UI cannot select/install incident asset");ui.confirmInstallation();check(ui.confirmation==null&&ui.port.writes.isEmpty(),"no install dialog or firmware command for withdrawn candidate");
  // Even a stale in-memory image cannot pass the existing final positive-button guards.
  ui.image=image;ui.confirmInstallation();check(ui.confirmation!=null,"stale selection fixture reached final guard");ui.confirmation.yes.run(null,0);check(ui.port.writes.isEmpty()&&!ui.transfer.flashStarted(),"stale selected image cannot bypass withdrawn authorization");
  System.out.println("Firmware trial withdrawal PASS:"+checks+" checks; withdrawn bytes cannot match FW25/FW28 authorization, engines and stale UI refuse them.");
 }
}'''
with tempfile.TemporaryDirectory(prefix='pwnring-trial-',dir='/tmp') as directory:
 tmp=Path(directory);test=tmp/'TrialCheck.java';test.write_text(java)
 subprocess.run(['javac','--release','8','-d',str(tmp),*[str(SRC/n) for n in ['Protocol.java','FirmwareImage.java','FirmwareTransfer.java','FirmwareCatalog.java']],str(test)],check=True,timeout=30)
 subprocess.run(['java','-cp',str(tmp),'com.bako.ringlab.TrialCheck',str(Path('/home/bako/ring/analysis/android-d24-reboot-race/candidate-root/android/assets'))],check=True,timeout=30)
