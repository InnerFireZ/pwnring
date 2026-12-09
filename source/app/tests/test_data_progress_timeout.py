"""Real engine + exact qualified09 bytes, deterministic 20ms host clock; no BLE/device calls."""
from pathlib import Path
import ast, json, subprocess, tempfile
A=Path(__file__).resolve().parents[1];S=A/'src/com/bako/ringlab'
parent=Path('/home/bako/ring/analysis/android-59-bus-bench/candidate-root/android')
nodes=[]
for n in ast.parse((A/'tests/test_original_charger_bench.py').read_text()).body:
    if isinstance(n,ast.With):break
    nodes.append(n)
ns={'__file__':str(A/'tests/test_original_charger_bench.py')}
exec(compile(ast.Module(body=nodes,type_ignores=[]),'existing-bench-fixture','exec'),ns)
fixture=ns['java']
java=r'''package com.bako.ringlab;
import java.io.*;import java.nio.file.*;import java.util.*;
public class DataProgressCheck {
 static int checks;static void ok(boolean v,String why){checks++;if(!v)throw new AssertionError(why);}
 static class Clock extends D18Check.Port {
  Map<Runnable,Long> due=new LinkedHashMap<>();Map<Runnable,Long> delay=new HashMap<>();boolean failSchedule;
  @Override public void schedule(Runnable r,long ms){if(failSchedule&&ms>0)throw new IllegalStateException("schedule failure");super.schedule(r,ms);if(ms>0){due.put(r,now+ms);delay.put(r,ms);}}
  @Override public void cancel(Runnable r){super.cancel(r);due.remove(r);delay.remove(r);}
  void zero(){int n=100;while(!immediate.isEmpty()){ok(n-->0,"bounded immediate queue");immediate.remove().run();}}
  void advance(long ms){ok(ms%20==0,"20ms test clock");for(long i=0;i<ms;i+=20){now+=20;int n=20;while(true){Runnable run=null;for(Map.Entry<Runnable,Long> e:due.entrySet())if(e.getValue()<=now){run=e.getKey();break;}if(run==null)break;ok(n-->0,"bounded due timers");due.remove(run);timers.remove(run);run.run();}zero();}}
  D18Check.Write accepted(long after){ok(cursor<writes.size(),"one outstanding actual write");D18Check.Write w=writes.get(cursor++);advance(after);w.accepted.run();zero();return w;}
  Runnable deadline(){ok(due.size()==1,"one active deadline");return due.keySet().iterator().next();}
 }
 static Clock first(){Clock p=new Clock();ok(p.engine.attestExternalBenchPower(D18Check.exact,true)&&p.engine.startExperimental(D18Check.exact,true),"real exact09 route start");ok((p.frame()[1]&255)==1,"BEGIN");p.ack(1,0);ok((p.frame()[1]&255)==2,"INFO");p.ack(2,0);ok(p.writes.get(p.cursor).b[1]==3,"first DATA");return p;}
 static byte[] expected(){byte[] b=new byte[1026];b[0]=1;System.arraycopy(D18Check.exact.bytes(),0,b,2,1024);return FirmwareTransfer.frame(3,b);}
 static byte[] delivered(Clock p,long interval){ByteArrayOutputStream b=new ByteArrayOutputStream();for(int i=0;i<52;i++){D18Check.Write w=p.accepted(interval);b.write(w.b,0,w.b.length);if(p.engine.state()!=FirmwareTransfer.State.TRANSFERRING)break;}return b.toByteArray();}
 static void failed(Clock p,String why){ok(p.engine.state()==FirmwareTransfer.State.FAILED&&p.engine.status().contains("unknown"),why);ok(p.engine.acknowledgedBytes()==0&&!p.engine.transferFinalized(),"no ACK/commit manufactured");}
 public static void main(String[]args)throws Exception {
  D18Check.assets=Paths.get(args[0]);D18Check.exact=FirmwareImage.parse(Files.readAllBytes(D18Check.assets.resolve("firmware/trial/BENCH_ORIGINAL_CHARGER_BATTERY_ONLY_RT11C_1.04.12_261130.bin")));
  Clock p=first();long start=p.now;byte[] bytes=delivered(p,800);
  if(args[1].equals("baseline")){failed(p,"old command deadline reproduces failure during advancing DATA writes");ok(bytes.length<1032,"old engine stopped before complete frame");System.out.println("BASELINE_REPRODUCED partial_frame_bytes="+bytes.length+" elapsed_ms="+(p.now-start));return;}
  ok(p.now-start==41600&&bytes.length==1032&&Arrays.equals(bytes,expected()),"52 slow accepted fragments exact CRC/frame/package bytes beyond old20s deadline");
  ok(p.engine.state()==FirmwareTransfer.State.TRANSFERRING&&p.engine.acknowledgedBytes()==0,"ATT delivery alone is not peer ACK");p.advance(19980);p.ack(3,0);ok(p.engine.acknowledgedBytes()==1024,"fresh final ATT to ACK window succeeds with one block");
  // A canceled timer already queued on the serialized thread must not kill the same Pending after rearm.
  p=first();Runnable old=p.deadline();D18Check.Write first=p.accepted(800);Runnable fresh=p.deadline();int writes=p.writes.size();long deadline=p.due.get(fresh);old.run();ok(p.engine.state()==FirmwareTransfer.State.TRANSFERRING&&fresh!=old,"stale old timer identity ignored");
  first.accepted.run();p.zero();ok(p.writes.size()==writes&&p.deadline()==fresh&&p.due.get(fresh)==deadline,"duplicate fragment callback gives no write or timeout credit");
  p.engine.onTransportError(1);first.accepted.run();fresh.run();p.zero();ok(p.engine.state()==FirmwareTransfer.State.FAILED&&p.writes.size()==writes,"late callbacks/timer after abort cannot resume or retry");
  p=first();p.advance(20000);failed(p,"no first DATA ATT progress fails20s");
  p=first();p.accepted(800);p.advance(19980);ok(p.engine.state()==FirmwareTransfer.State.TRANSFERRING,"budget follows actual acceptance");p.advance(20);failed(p,"stalled next write expires20s from last acceptance");
  p=first();ok(delivered(p,20).length==1032,"all DATA ATT delivered");p.advance(19980);ok(p.engine.state()==FirmwareTransfer.State.TRANSFERRING,"fresh ACK wait not yet due");p.advance(20);failed(p,"missing peerACK expires20s after final ATT");
  p=first();for(int i=0;i<51;i++)p.accepted(800);int finalAt=p.cursor;ok(p.writes.get(finalAt).b.length==12,"final52nd fragment submitted");p.ack(3,0);ok(p.engine.acknowledgedBytes()==0,"early deviceACK waits final local acceptance");p.accepted(800);ok(p.engine.acknowledgedBytes()==1024,"held ACK completes only after final ATT");
  p=first();p.advance(4000);Runnable active=p.deadline();ok(!p.engine.onAck(FirmwareTransfer.frame(3,new byte[]{0}),2)&&p.deadline()==active,"wrong-session ACK cannot refresh deadline");p.advance(16000);failed(p,"wrong-session traffic is not DATA progress");
  p=first();p.current=D18Check.ready(2);int count=p.writes.size();p.accepted(800);ok(p.engine.state()==FirmwareTransfer.State.FAILED&&p.writes.size()==count,"session change before next send fails without further writes");
  p=first();p.failSchedule=true;count=p.writes.size();p.accepted(800);ok(p.engine.state()==FirmwareTransfer.State.FAILED&&p.writes.size()==count&&p.due.isEmpty(),"rearm scheduling failure fails closed without new fragment");
  // Other commands keep their original fixed budgets and byte protocol.
  p=new Clock();ok(p.engine.attestExternalBenchPower(D18Check.exact,true)&&p.engine.startExperimental(D18Check.exact,true),"fixed BEGIN");old=p.deadline();p.accepted(800);ok(p.deadline()==old&&p.due.get(old)==21000L,"BEGIN acceptance does not rearm20s");p.advance(19200);ok(p.engine.state()==FirmwareTransfer.State.FAILED,"BEGIN timeout unchanged");
  p=first();int commands=0;while(!p.engine.transferFinalized()){ok(commands++<70,"bounded exact package transfer");byte[] frame=p.frame();if(frame[1]==4)ok(p.delay.get(p.deadline())==35000L,"CMD4 still35s");p.ack(frame[1]&255,0);}
  ok(p.delay.get(p.deadline())==20000L,"CMD5 pending original20s");ok(!p.engine.onRebootWriteError(2)&&p.engine.onRebootWriteError(1),"only actual current fully ACKed CMD5 qualifies error wait");ok(p.engine.state()==FirmwareTransfer.State.WAITING_DISCONNECT&&p.delay.get(p.deadline())==35000L,"C5 error waits original35s without fabricated ATT success");
  ok(Boolean.FALSE.equals(p.engine.evidence().get("cmd5_att_accepted")),"ATTfalse retained");p.engine.onDisconnected(1);ok(p.delay.get(p.deadline())==120000L,"fresh readback remains120s");p.current=D18Check.readback(2);ok(p.engine.onReadback(p.current)&&p.engine.state()==FirmwareTransfer.State.BENCH_RECONNECT_OBSERVED,"exact target BENCH reconnect unchanged");old.run();ok(p.engine.state()==FirmwareTransfer.State.BENCH_RECONNECT_OBSERVED,"old pending timer cannot mutate terminal");
  System.out.println("DATA_PROGRESS_PASS checks="+checks+" clock_ms=20 slow52fragments_ms=41600 exact_bytes=true stale_timer/no_progress/earlyACK/wrongsession/C5_preserved=true");
 }
}'''
runs=[]
with tempfile.TemporaryDirectory(prefix='android60-data-progress-',dir='/tmp')as folder:
    t=Path(folder);(t/'D18Check.java').write_text(fixture);(t/'DataProgressCheck.java').write_text(java)
    for label,src in [('baseline',parent/'src/com/bako/ringlab'),('fixed',S)]:
        out=t/label;out.mkdir()
        commands=[['javac','--release','8','-d',str(out),str(S/'Protocol.java'),str(S/'FirmwareImage.java'),str(S/'FirmwareCatalog.java'),str(src/'FirmwareTransfer.java'),str(t/'D18Check.java'),str(t/'DataProgressCheck.java')],['java','-cp',str(out),'com.bako.ringlab.DataProgressCheck',str(A/'assets'),label]]
        for command in commands:
            r=subprocess.run(command,capture_output=True,text=True,timeout=60);runs.append(dict(label=label,command=command,returncode=r.returncode,stdout=r.stdout,stderr=r.stderr));assert r.returncode==0,r.stdout+r.stderr
H=A.parents[1]/'checks';H.mkdir(exist_ok=True);(H/'data-progress-timeout.json').write_text(json.dumps(dict(passed=True,actual_engine=True,clock_tick_ms=20,baseline_reproduced=True,device_access=False,runs=runs),indent=2)+'\n')
for r in runs:
    if r['stdout']:print(r['stdout'].strip())
