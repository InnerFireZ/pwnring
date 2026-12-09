"""Actual Java engine/catalog and extracted UI method models; no Android/device execution."""
from pathlib import Path
import subprocess,tempfile,json,hashlib
A=Path(__file__).resolve().parents[1];S=A/'src/com/bako/ringlab';activity=(S/'FirmwareActivity.java').read_text()
def method(signature):
 start=activity.index(signature);end=activity.index('{',start)+1;depth=1
 while depth:depth+=(activity[end]=='{')-(activity[end]=='}');end+=1
 return activity[start:end]
methods='\n'.join(method(x)for x in ['private void selectCatalogTarget()','private boolean candidateReady()','private FirmwareImage.Release installRelease()','private void beginBattery()','private void confirmInstallation()'])
java=r'''package com.bako.ringlab;
import java.io.*;import java.nio.file.*;import java.util.*;
class AlertDialog {interface Click{void run(Object d,int w);}String title,details;Click yes,no;boolean shown;
 void setCanceledOnTouchOutside(boolean b){D18Check.ok(!b,"explicitdialog");}void setOnCancelListener(java.util.function.Consumer<Object> c){}void show(){shown=true;}
 static class Builder{AlertDialog d=new AlertDialog();Builder(Object c){}Builder setTitle(String s){d.title=s;return this;}Builder setMessage(String s){d.details=s;return this;}Builder setPositiveButton(String s,Click c){d.yes=c;return this;}Builder setNegativeButton(String s,Click c){d.no=c;return this;}AlertDialog create(){return d;}}}
class WindowManager{static class LayoutParams{static final int FLAG_KEEP_SCREEN_ON=128;}}
class Window{void addFlags(int n){}}
public class D18Check {
 static final String MAC="XX:XX:XX:XX:XX:XX",HW="RT11C_V1.0",FW="RT11C_1.04.11_261130",TO="RT11C_1.04.12_261130",SHA="26ee0ba474b6d0c35f54af5b0ff8f85c6c27626eb7eddaa66afbfc1ddd7c84e9";
 static final int EXPECTED_PACKAGE_BYTES=64616;
 static Path assets;static FirmwareImage exact,old04;static int checks;
 static void ok(boolean v,String why){checks++;if(!v)throw new AssertionError(why);}
 static FirmwareTransfer.Preflight pf(String mac,String hw,String fw,int bat,long at,long session,int mtu,boolean svc,boolean sub,boolean exclusive){return new FirmwareTransfer.Preflight(mac,hw,fw,bat,at,session,mtu,svc,sub,exclusive);}
 static FirmwareTransfer.Preflight ready(long session){return pf(MAC,HW,FW,-1,-1,session,20,true,true,true);}
 static FirmwareTransfer.Preflight readback(long session){return pf(MAC,HW,TO,-1,-1,session,20,true,true,true);}
 static class Write{byte[] b;Runnable accepted;Write(byte[] b,Runnable r){this.b=b.clone();accepted=r;}}
 static class Port implements FirmwareTransfer.Port{
  long now=1000;FirmwareTransfer.Preflight current=ready(1);List<Write>writes=new ArrayList<>();ArrayDeque<Runnable>immediate=new ArrayDeque<>();List<Runnable>timers=new ArrayList<>();int cursor;boolean failSend;FirmwareTransfer engine=new FirmwareTransfer(this);
  public void send(byte[] b,boolean response,Runnable accepted){ok(response&&b.length<=20,"20B WR only");writes.add(new Write(b,accepted));if(failSend)throw new IllegalStateException("uncertainTX");}
  public void schedule(Runnable r,long delay){if(delay==0)immediate.add(r);else timers.add(r);}public void cancel(Runnable r){immediate.remove(r);timers.remove(r);}public FirmwareTransfer.Preflight currentPreflight(){return current;}public long nowMs(){return now;}public void changed(){}
  byte[] frame(){ByteArrayOutputStream b=new ByteArrayOutputStream();int limit=100;while(cursor<writes.size()){ok(limit-->0,"boundedframe");Write w=writes.get(cursor++);b.write(w.b,0,w.b.length);w.accepted.run();while(!immediate.isEmpty())immediate.remove().run();}byte[] out=b.toByteArray();ok(out.length>=6&&out.length==6+FirmwareImage.u16(out,2),"frameextent");return out;}
  void ack(int cmd,int result){ok(engine.onAck(FirmwareTransfer.frame(cmd,new byte[]{(byte)result}),1),"ackhandled");}
 }
 FirmwareCatalog.Entry target;FirmwareImage reference,image;FirmwareTransfer transfer;String address=MAC,hardware=HW,firmware=FW,betaTargetVersion=Protocol.ACCESSORY_FIRMWARE,message="";Object gatt=new Object(),uartRx=new Object(),otaRx=new Object();boolean destroyed,batteryCheck=true,servicesVerified=true,exclusiveConnection=true;int battery=-1,subscriptions,aborts;Object lastSubscription;enum Step{NONE,CONFIRM,UART_ENABLE,OTA_ENABLE}Step step=Step.CONFIRM;AlertDialog confirmation;Port port=new Port();
 D18Check(){transfer=port.engine;}FirmwareCatalog.Assets getAssets(){return n->Files.newInputStream(assets.resolve(n));}boolean normalStopped(){return true;}void beginOwnerProbe(FirmwareImage selected){if(!transfer.hasExternalBenchPowerAttestation(selected))throw new IllegalStateException();ownerProbes++;}int ownerProbes;boolean isFinishing(){return false;}void refresh(){}Window getWindow(){return new Window();}void waitFor(Step s){step=s;}void subscribe(Object c,boolean b){ok(b,"enableonly");subscriptions++;lastSubscription=c;}void abort(String s){aborts++;transfer.clearBenchPowerAttestation();message=s;step=Step.NONE;}
'''+methods+r'''
 static void noStart(Port p,String why){ok(!p.engine.startExperimental(exact,true)&&p.writes.isEmpty()&&!p.engine.flashStarted(),why);}
 public static void main(String[] args)throws Exception{
  assets=Paths.get(args[0]);exact=FirmwareImage.parse(Files.readAllBytes(assets.resolve("firmware/trial/BENCH_ORIGINAL_CHARGER_BATTERY_ONLY_RT11C_1.04.12_261130.bin")));old04=FirmwareImage.parse(Files.readAllBytes(Paths.get(args[1]).resolve("firmware/trial/EXPERIMENTAL_FIRST_BOOT_RT11C_1.04.04_261129.bin")));
  for(String old:new String[]{"RT11C_1.04.01_251215","RT11C_1.04.02_261128","RT11C_1.04.03_261129","RT11C_1.04.04_261129","RT11C_1.04.05_261129","RT11C_1.04.08_261129","RT11C_1.04.09_261129","RT11C_1.04.10_261130",TO})ok(FirmwareImage.experimentalFor(MAC,HW,old)==null,"only06source allowed: "+old);
  ok(exact.sha256.equals(SHA)&&exact.length()==EXPECTED_PACKAGE_BYTES&&exact.version.equals(TO),"exactpackage");ok(exact.isExternalPowerBenchFor(MAC,HW,FW)&&!exact.isApprovedFor(MAC,HW,FW),"exactbenchonly");ok(!old04.isExternalPowerBenchFor(MAC,HW,FW)&&!old04.isExperimentalFor(MAC,HW,"RT11C_1.04.03_261129"),"oldroute_retired");
  ok(FirmwareCatalog.forHardware(HW).loadExperimental(n->Files.newInputStream(assets.resolve(n)),MAC,FW).sha256.equals(SHA),"uniquecatalogasset");
  byte[] bad=exact.bytes();bad[bad.length-1]^=1;try{FirmwareImage.parse(bad);throw new AssertionError("badpackage");}catch(IllegalArgumentException yes){checks++;}
  Port p=new Port();noStart(p,"nakedbenchcannotbypassbattery");ok(!p.engine.attestExternalBenchPower(exact,false),"explicitfalse");noStart(p,"falseattest");
  for(int which=0;which<8;which++){p=new Port();String mac=which==0?"XX:XX:XX:XX:XX:XX":MAC,hw=which==1?"RT11CR_V1.0":HW,fw=which==2?"RT11C_1.04.03_261129":FW;p.current=pf(mac,hw,fw,-1,-1,1,which==3?19:20,which!=4,which!=5,which!=6);ok(!p.engine.attestExternalBenchPower(which==7?old04:exact,true),"wrongadmission"+which);noStart(p,"wrongadmission0TX"+which);}
  p=new Port();ok(p.engine.attestExternalBenchPower(exact,true),"attest");p.now=31001;noStart(p,"expired");ok(!p.engine.hasExternalBenchPowerAttestation(exact),"expiredcleared");
  p=new Port();ok(p.engine.attestExternalBenchPower(exact,true),"clockticket");p.now=999;noStart(p,"clockrollback");
  p=new Port();ok(p.engine.attestExternalBenchPower(exact,true),"sessionticket");p.current=ready(2);noStart(p,"sessionchanged");
  p=new Port();ok(p.engine.attestExternalBenchPower(exact,true),"disconnectticket");p.engine.onDisconnected(1);noStart(p,"disconnectcleared");
  p=new Port();ok(p.engine.attestExternalBenchPower(exact,true),"transportticket");p.engine.onTransportError(1);noStart(p,"transportcleared");
  p=new Port();ok(p.engine.attestExternalBenchPower(exact,true),"cancelledticket");ok(!p.engine.startExperimental(exact,false),"unconfirmed");noStart(p,"unconfirmedconsumes");
  p=new Port();ok(p.engine.attestExternalBenchPower(exact,true),"normalticket");ok(!p.engine.start(exact,true),"normalstillblocked");noStart(p,"normalattemptconsumes");
  p=new Port();ok(p.engine.attestExternalBenchPower(exact,true),"faultticket");p.failSend=true;ok(!p.engine.startExperimental(exact,true)&&p.engine.flashStarted(),"uncertainfirstTXtruthful");ok(!p.engine.hasExternalBenchPowerAttestation(exact)&&!p.engine.attestExternalBenchPower(exact,true),"norearmuncertain");
  p=new Port();ok(p.engine.attestExternalBenchPower(exact,true),"readyticket");ok(p.engine.startExperimental(exact,true),"externalbenchstart");ok((p.frame()[1]&255)==1,"BEGINfirst");p.ack(1,1);ok(p.engine.state()==FirmwareTransfer.State.FAILED&&p.cursor==p.writes.size(),"layoutfailureNoDATA");
  p=new Port();ok(p.engine.attestExternalBenchPower(exact,true)&&p.engine.startExperimental(exact,true),"fullstart");ok((p.frame()[1]&255)==1,"fullBEGIN");p.ack(1,0);ok((p.frame()[1]&255)==2,"metadata");p.ack(2,0);ByteArrayOutputStream body=new ByteArrayOutputStream();int blocks=0;
  while(body.size()<exact.length()){byte[] data=p.frame();ok((data[1]&255)==3&&FirmwareImage.u16(data,6)==++blocks,"dataindex");body.write(data,8,data.length-8);p.ack(3,0);}
  ok(blocks==(exact.length()+1023)/1024&&Arrays.equals(body.toByteArray(),exact.bytes()),"fullpackageexact");ok((p.frame()[1]&255)==4,"checksum");p.ack(4,0);ok((p.frame()[1]&255)==5,"rebootrequest");p.engine.onDisconnected(1);ok(p.engine.state()==FirmwareTransfer.State.WAITING_READBACK,"disconnectnotfinal");ok(!p.engine.onReadback(ready(1)),"sameSessionRejected");ok(p.engine.onReadback(readback(2)),"freshreconnect");ok(p.engine.state()==FirmwareTransfer.State.BENCH_RECONNECT_OBSERVED,"notVERIFIED");Map<String,Object> e=p.engine.evidence();ok(Boolean.FALSE.equals(e.get("verified"))&&Boolean.FALSE.equals(e.get("boot_verified"))&&Boolean.FALSE.equals(e.get("activation_verified"))&&e.get("power_source").equals("operator_attested_original_charger")&&Boolean.FALSE.equals(e.get("power_measured_by_app"))&&((Number)e.get("initial_battery")).intValue()==-1&&((Number)e.get("initial_battery_read_at_ms")).longValue()==-1,"truthfulunknownbatteryandproof");
  p.engine.onDisconnected(1);p.engine.onTransportError(1);for(Write w:p.writes)w.accepted.run();ok(e.equals(p.engine.evidence()),"latecallbackssealed");
  D18Check ui=new D18Check();ui.selectCatalogTarget();ok(ui.candidateReady()&&ui.installRelease()!=null,"UIexactselection");ui.beginBattery();ok(ui.step==Step.OTA_ENABLE&&ui.lastSubscription==ui.otaRx&&ui.battery==-1,"skipNUSonlyexact");ui.step=Step.CONFIRM;ui.confirmInstallation();ok(ui.confirmation.title.equals("Confirm original charger")&&ui.confirmation.details.contains("ORIGINAL CHARGER is connected")&&ui.confirmation.details.contains("DPS is OFF and disconnected")&&!ui.confirmation.details.contains("3.28")&&ui.port.writes.isEmpty(),"firstattestdialog0TX");ui.confirmation.yes.run(null,0);ok(ui.confirmation.title.equals("Start bench firmware update?")&&ui.confirmation.details.contains("Battery: unavailable")&&ui.port.writes.isEmpty(),"secondInstall0TX");ui.confirmation.yes.run(null,0);ok(!ui.transfer.flashStarted()&&ui.port.writes.isEmpty()&&ui.ownerProbes==1,"explicitInstallrequiresfreshownerprobe");
  ui=new D18Check();ui.selectCatalogTarget();ui.confirmInstallation();ui.confirmation.yes.run(null,0);ui.port.now=31001;ui.confirmation.yes.run(null,0);ok(ui.port.writes.isEmpty(),"expiredUIfinal0TX");
  ui=new D18Check();ui.selectCatalogTarget();ui.confirmInstallation();ui.confirmation.no.run(null,0);ok(ui.port.writes.isEmpty()&&!ui.transfer.hasExternalBenchPowerAttestation(exact),"UIcancel0TX");
  System.out.println("Original-charger08to09 actual engine/catalog/UI PASS:"+checks+" checks; exactroute,expiry/session/attempt/no-replay,batteryunknown,noVERIFIED,62blocks/20BWR");
 }
}'''
H=A.parents[1]/'checks';H.mkdir(exist_ok=True);runs=[]
with tempfile.TemporaryDirectory(prefix='d18-bench-ui-',dir='/tmp')as tmp:
 t=Path(tmp);j=t/'D18Check.java';j.write_text(java)
 for cmd in [['javac','--release','8','-d',str(t),*[str(S/n)for n in ['Protocol.java','FirmwareImage.java','FirmwareCatalog.java','FirmwareTransfer.java']],str(j)],['java','-cp',str(t),'com.bako.ringlab.D18Check',str(A/'assets'),'/home/bako/ring/analysis/android-d24-reboot-race/candidate-root/android/assets']]:
  r=subprocess.run(cmd,capture_output=True,text=True,timeout=60);runs.append(dict(command=cmd,returncode=r.returncode,stdout=r.stdout,stderr=r.stderr));(H/'original-charger-checks.json').write_text(json.dumps(dict(passed=r.returncode==0,runs=runs,device_access=False),indent=2)+'\n');assert r.returncode==0,r.stdout+r.stderr
print(runs[-1]['stdout'].strip())
