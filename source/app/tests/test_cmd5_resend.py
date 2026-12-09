"""CMD5 bounded-resend contract on the live FW17->FW45 release route: real engine + mock Port, no BLE/device."""
from pathlib import Path
import subprocess,tempfile
A=Path(__file__).resolve().parents[1];S=A/'src/com/bako/ringlab'
java=r'''package com.bako.ringlab;
import java.io.*;import java.nio.file.*;import java.util.*;
public class Cmd5ResendCheck{
 static int checks;static void ok(boolean v,String why){checks++;if(!v)throw new AssertionError(why);}
 static final String MAC="XX:XX:XX:XX:XX:XX",HW="RT11C_V1.0",SOURCE="RT11C_1.00.17_251215",TARGET="RT11C_1.04.45_261205";
 static class Write{byte[] b;Runnable accepted;Write(byte[] b,Runnable r){this.b=b.clone();accepted=r;}}
 static class Port implements FirmwareTransfer.Port{
  long now=1000;FirmwareTransfer.Preflight current;List<Write>writes=new ArrayList<Write>();ArrayDeque<Runnable>immediate=new ArrayDeque<Runnable>();List<Runnable>timers=new ArrayList<Runnable>();Map<Runnable,Long>delay=new HashMap<Runnable,Long>();int cursor;
  FirmwareTransfer engine=new FirmwareTransfer(this);
  public void send(byte[] b,boolean response,Runnable accepted){ok(response&&b.length<=20,"20B WR only");writes.add(new Write(b,accepted));}
  public void schedule(Runnable r,long d){if(d==0)immediate.add(r);else{timers.add(r);delay.put(r,d);}}
  public void cancel(Runnable r){immediate.remove(r);timers.remove(r);delay.remove(r);}
  public FirmwareTransfer.Preflight currentPreflight(){return current;}
  public long nowMs(){return now;}
  public void changed(){}
  FirmwareTransfer.Preflight pf(int session){return new FirmwareTransfer.Preflight(MAC,HW,SOURCE,80,now,session,20,true,true,true);}
  byte[] frame(){ByteArrayOutputStream b=new ByteArrayOutputStream();int limit=8000;while(cursor<writes.size()){ok(limit-->0,"boundedframe");Write w=writes.get(cursor++);b.write(w.b,0,w.b.length);w.accepted.run();while(!immediate.isEmpty())immediate.remove().run();}byte[] out=b.toByteArray();ok(out.length>=6&&out.length==6+FirmwareImage.u16(out,2),"frameextent");return out;}
  void ack(int cmd){ok(engine.onAck(FirmwareTransfer.frame(cmd,new byte[]{0}),1),"ackhandled");}
 }
 static void throughCmd4(Port p){int guard=0;while(!p.engine.transferFinalized()){ok(guard++<8000,"bounded transfer");byte[] f=p.frame();p.ack(f[1]&255);}}
 public static void main(String[] args)throws Exception{
  FirmwareImage target=FirmwareImage.parse(Files.readAllBytes(Paths.get(args[0],"firmware","releases",TARGET+".bin")));
  ok(target.version.equals(TARGET),"target package");
  Port p=new Port();p.current=p.pf(1);ok(p.engine.start(target,true),"normal FW17->FW45 start");
  throughCmd4(p);
  ok(p.cursor<p.writes.size()&&(p.writes.get(p.cursor).b[1]&255)==5,"CMD5 submitted, unaccepted");
  int base=p.writes.size();
  ok(p.engine.onRebootWriteError(1),"write-error 133 qualifies");
  ok(p.engine.state()==FirmwareTransfer.State.WAITING_DISCONNECT&&p.timers.size()==1&&p.delay.get(p.timers.get(0))==35000L,"error waits bounded35s");
  ok(Boolean.TRUE.equals(p.engine.evidence().get("cmd4_ack_success"))&&Boolean.TRUE.equals(p.engine.evidence().get("cmd5_submitted"))&&!Boolean.TRUE.equals(p.engine.evidence().get("cmd5_att_accepted")),"133 fabricates no accepted evidence");
  p.timers.get(0).run();
  ok(p.engine.state()==FirmwareTransfer.State.TRANSFERRING&&p.writes.size()==base+1&&(p.writes.get(base).b[1]&255)==5,"35s no-disconnect resends CMD5 once");
  ok(p.engine.status().contains("re-sending")&&p.timers.size()==1&&p.delay.get(p.timers.get(0))==20000L,"resend re-arms20s and reports");
  p.timers.get(0).run();
  ok(p.engine.state()==FirmwareTransfer.State.TRANSFERRING&&p.writes.size()==base+2&&(p.writes.get(base+1).b[1]&255)==5,"cmd5 timeout resends again");
  p.timers.get(0).run();
  ok(p.engine.state()==FirmwareTransfer.State.FAILED&&p.engine.status().contains("unknown")&&p.writes.size()==base+2&&p.timers.isEmpty(),"bounded resends exhaust to unknown outcome, timers cleared");
  ok(!Boolean.TRUE.equals(p.engine.evidence().get("cmd5_att_accepted"))&&!Boolean.TRUE.equals(p.engine.evidence().get("disconnect_observed")),"resends fabricate no accepted/disconnect evidence");
  Port q=new Port();q.current=q.pf(1);ok(q.engine.start(target,true),"accepted path start");
  throughCmd4(q);
  Write c5=q.writes.get(q.writes.size()-1);ok((c5.b[1]&255)==5,"CMD5 pending on accepted path");
  c5.accepted.run();
  ok(q.engine.state()==FirmwareTransfer.State.WAITING_DISCONNECT&&q.timers.size()==1&&q.delay.get(q.timers.get(0))==35000L&&q.engine.status().equals("Reboot requested; waiting for disconnect and firmware readback"),"accepted CMD5 behavior/status/deadline retained");
  q.engine.onDisconnected(1);
  ok(q.engine.state()==FirmwareTransfer.State.WAITING_READBACK&&q.delay.get(q.timers.get(0))==120000L,"disconnect->readback120s");
  ok(q.engine.onReadback(new FirmwareTransfer.Preflight(MAC,HW,TARGET,80,q.now,2,20,true,true,true))&&q.engine.state()==FirmwareTransfer.State.VERIFIED,"readback verifies FW17->FW45 flip");
  ok(Boolean.TRUE.equals(q.engine.evidence().get("verified"))&&TARGET.equals(q.engine.evidence().get("readback_firmware")),"evidence verified target");
  System.out.println("CMD5_RESEND_PASS checks="+checks+" route=FW17->FW45 normal");
 }
}'''
runs=[]
with tempfile.TemporaryDirectory(prefix='cmd5-resend-',dir='/tmp')as folder:
    t=Path(folder);(t/'Cmd5ResendCheck.java').write_text(java)
    for command in [['javac','--release','8','-d',str(t),*[str(S/n)for n in ['Protocol.java','FirmwareImage.java','FirmwareTransfer.java','FirmwareCatalog.java']],str(t/'Cmd5ResendCheck.java')],['java','-cp',str(t),'com.bako.ringlab.Cmd5ResendCheck',str(A/'assets')]]:
        r=subprocess.run(command,capture_output=True,text=True,timeout=180);runs.append(dict(command=command,returncode=r.returncode,stdout=r.stdout,stderr=r.stderr));assert r.returncode==0,r.stdout+r.stderr
for r in runs[1:]:
    if r['stdout']:print(r['stdout'].strip())
print('CMD5-RESEND-TEST-OK')