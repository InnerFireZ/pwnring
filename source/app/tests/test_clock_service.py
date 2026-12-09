#!/usr/bin/env python3
"""Execute actual normal-control startup; clock sync stays on owner/current unit."""
from pathlib import Path
import subprocess,tempfile
ROOT=Path(__file__).resolve().parents[1]
source=(ROOT/'src/com/bako/ringlab/RingService.java').read_text()
start=source.index('private void startNormalControls()');end=source.index('private void onFrame(',start)
method=source[start:end]
java='''import java.util.*;import com.bako.ringlab.Protocol;
class Handler {void postDelayed(Runnable r,long ms){}}
class Service {boolean ready=true,hidTrafficPaused,owner=true,accessoryOwner;String firmware=Protocol.R11C_HID_FIRMWARE;Runnable batteryPoll;Handler handler=new Handler();List<byte[]> sent=new ArrayList<>();
 boolean canControlHid(){return owner;}boolean isHidAvailable(){return ready&&Protocol.hidFirmware(firmware);}boolean isAccessoryFirmware(){return false;}void changed(){}void send(byte[] b,Runnable done){sent.add(b);}
'''+method+'''void start(){startNormalControls();}}
public class ClockServiceCheck {
 static void check(boolean v){if(!v)throw new AssertionError();}
 static long count(Service s){return s.sent.stream().filter(b->b[0]==0x72&&b[1]==(byte)0xf5).count();}
 public static void main(String[] ignored){
  Service s=new Service();s.start();check(count(s)==1&&s.sent.size()==2);
  byte[] b=s.sent.get(0);check(Protocol.valid(b));int seconds=(b[3]&255)|((b[4]&255)<<8)|((b[5]&255)<<16)|((b[6]&255)<<24);check(seconds>=0&&seconds<86400);
  s=new Service();s.firmware=Protocol.R11C_HID_FIRMWARE_02;s.start();check(count(s)==1&&s.sent.size()==2);
  s=new Service();s.owner=false;s.start();check(count(s)==0);
  s=new Service();s.hidTrafficPaused=true;s.start();check(s.sent.isEmpty());
  s=new Service();s.ready=false;s.start();check(s.sent.isEmpty());
  s=new Service();s.firmware="RT11CR_1.02.01_260424";s.start();check(count(s)==1&&s.sent.size()==2);
  for(String fw:new String[]{"RT11C_1.00.12_250610","RT11CR_1.01.11_260424","RT11C_1.04.03_261128","RT11C_1.04.02_261129","unknown"}){s=new Service();s.firmware=fw;s.start();check(count(s)==0);}
  System.out.println("Clock startup PASS: actual service method, owner/current-version gate, paused/disconnected refusal");
 }}'''
with tempfile.TemporaryDirectory(prefix='pwnring-clock-service-') as temp:
 out=Path(temp);test=out/'ClockServiceCheck.java';test.write_text(java)
 subprocess.run(['javac','--release','8','-d',out,ROOT/'src/com/bako/ringlab/Protocol.java',test],check=True,timeout=30)
 subprocess.run(['java','-cp',out,'ClockServiceCheck'],check=True,timeout=30)
