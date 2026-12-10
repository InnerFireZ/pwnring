import com.bako.ringlab.FirmwareImage;
import com.bako.ringlab.FirmwareTransfer;
import java.io.ByteArrayOutputStream;
import java.lang.reflect.*;
import java.util.*;

public final class FirmwareTransferTest {
    static void check(boolean value){if(!value)throw new AssertionError();}
    static final class Write {
        final byte[] bytes;final boolean withResponse;final Runnable accepted;
        Write(byte[] bytes,boolean withResponse,Runnable accepted){this.bytes=bytes;this.withResponse=withResponse;this.accepted=accepted;}
    }
    static final class Fake implements FirmwareTransfer.Port {
        final FirmwareTransfer transfer=new FirmwareTransfer(this);
        final List<Write> writes=new ArrayList<>();
        final ArrayDeque<Runnable> immediate=new ArrayDeque<>();
        final LinkedHashSet<Runnable> timers=new LinkedHashSet<>();
        FirmwareTransfer.Preflight current=preflight(1,80,1000,true);
        int cursor;long now=1000;boolean throwSend,allowLowBattery;
        public void send(byte[] bytes,boolean withResponse,Runnable accepted){if(throwSend)throw new IllegalStateException();writes.add(new Write(bytes.clone(),withResponse,accepted));}
        public void schedule(Runnable action,long delay){if(delay==0)immediate.add(action);else timers.add(action);}
        public void cancel(Runnable action){immediate.remove(action);timers.remove(action);}
        public FirmwareTransfer.Preflight currentPreflight(){return current;}
        public long nowMs(){return now;}
        public boolean allowLowBattery(){return allowLowBattery;}
        public void changed(){}
        void zero(){int budget=1000;while(!immediate.isEmpty()){check(budget-->0);immediate.remove().run();}}
        byte[] frame(){
            ByteArrayOutputStream result=new ByteArrayOutputStream();int budget=1000;
            while(cursor<writes.size()){check(budget-->0);Write w=writes.get(cursor++);result.write(w.bytes,0,w.bytes.length);w.accepted.run();zero();}
            byte[] frame=result.toByteArray();check(frame.length>=6&&frame.length==6+((frame[2]&255)|((frame[3]&255)<<8)));return frame;
        }
    }
    static FirmwareTransfer.Preflight preflight(long session,int battery,long readAt,boolean ready) {
        return new FirmwareTransfer.Preflight("30:31:47:33:13:04",FirmwareImageTest.HW,FirmwareImageTest.SOURCE,battery,readAt,session,244,ready,ready,ready);
    }
    static FirmwareImage image(){
        byte[] b=Arrays.copyOf(FirmwareImageTest.fixture(FirmwareImageTest.HW,FirmwareImageTest.TARGET),0x2804);
        FirmwareImageTest.put32(b,4,b.length-80);FirmwareImageTest.put32(b,8,b.length-80);
        FirmwareImageTest.put32(b,0x58,b.length-0x450);FirmwareImageTest.seal(b);return FirmwareImage.parse(b);
    }
    static void field(Object target,String name,Object value)throws Exception {Field f=target.getClass().getDeclaredField(name);f.setAccessible(true);f.set(target,value);}
    /** Test only: enter the private engine using a synthetic release; production approval is separately required to reject all images. */
    static Fake engine(int fragment,boolean withoutResponse)throws Exception {
        Fake fake=new Fake();FirmwareImage image=image();
        Class<?> type=Class.forName("com.bako.ringlab.FirmwareImage$Release");Constructor<?> c=type.getDeclaredConstructors()[0];c.setAccessible(true);
        Object release=c.newInstance("30:31:47:33:13:04",image.sha256,image.hardware,FirmwareImageTest.SOURCE,image.version,fragment,withoutResponse);
        field(fake.transfer,"initial",fake.current);field(fake.transfer,"image",image);field(fake.transfer,"bytes",image.bytes());field(fake.transfer,"release",release);
        field(fake.transfer,"state",FirmwareTransfer.State.TRANSFERRING);field(fake.transfer,"flashStarted",true);
        Method request=FirmwareTransfer.class.getDeclaredMethod("request",int.class,byte[].class);request.setAccessible(true);request.invoke(fake.transfer,1,new byte[0]);return fake;
    }
    static byte[] ack(int command,int result){return FirmwareTransfer.frame(command,new byte[]{(byte)result});}
    static void acknowledge(Fake f,int command){check(f.transfer.onAck(ack(command,0),1));}
    static Fake firstBlock(int fragment)throws Exception {Fake f=engine(fragment,true);check(Arrays.equals(f.frame(),new byte[]{(byte)0xbc,1,0,0,(byte)0xff,(byte)0xff}));acknowledge(f,1);check((f.frame()[1]&255)==2);acknowledge(f,2);return f;}
    static Fake completed(int fragment,boolean withoutResponse)throws Exception {
        Fake f=engine(fragment,withoutResponse);ByteArrayOutputStream body=new ByteArrayOutputStream();int blocks=0;
        while(f.transfer.state()==FirmwareTransfer.State.TRANSFERRING){
            int before=f.writes.size()-1;byte[] encoded=f.frame();int command=encoded[1]&255;
            check(FirmwareImageTest.crc(Arrays.copyOfRange(encoded,6,encoded.length),0,0xffff)==((encoded[4]&255)|((encoded[5]&255)<<8)));
            if(command==2){
                check(encoded.length==15&&encoded[6]==1&&FirmwareImageTest.u32(encoded,7)==image().length());
                byte[] data=image().bytes();int sum=0;for(byte value:data)sum+=value&255;
                check(((encoded[11]&255)|((encoded[12]&255)<<8))==FirmwareImageTest.crc(data,0,0xffff));
                check(((encoded[13]&255)|((encoded[14]&255)<<8))==(sum&65535));
            }
            if(command==3){
                blocks++;check(((encoded[6]&255)|((encoded[7]&255)<<8))==blocks);body.write(encoded,8,encoded.length-8);
                for(int i=before;i<f.writes.size();i++)check(f.writes.get(i).withResponse==!withoutResponse&&f.writes.get(i).bytes.length<=fragment);
            }
            if(command==5)break;
            check(f.transfer.state()!=FirmwareTransfer.State.VERIFIED);acknowledge(f,command);
        }
        check(Arrays.equals(body.toByteArray(),image().bytes())&&f.transfer.acknowledgedBytes()==image().length());
        check(f.transfer.state()==FirmwareTransfer.State.WAITING_DISCONNECT&&f.transfer.transferFinalized());return f;
    }
    public static void main(String[] args)throws Exception {
        check(Arrays.equals(FirmwareTransfer.frame(1,new byte[0]),new byte[]{(byte)0xbc,1,0,0,(byte)0xff,(byte)0xff}));
        check(Arrays.equals(ack(3,0),new byte[]{(byte)0xbc,3,1,0,(byte)0xbf,0x40,0}));
        for(boolean confirmed:new boolean[]{false,true}){Fake f=new Fake();check(!f.transfer.start(image(),confirmed)&&f.writes.isEmpty()&&!f.transfer.flashStarted());}
        for(FirmwareTransfer.Preflight p:new FirmwareTransfer.Preflight[]{null,preflight(1,49,1000,true),preflight(1,101,1000,true),preflight(1,80,1001,true),preflight(1,80,-1,true),preflight(1,80,1000,false)}){
            Fake f=new Fake();f.current=p;check(!f.transfer.start(image(),true)&&f.writes.isEmpty());
        }
        Method preflightReason=FirmwareTransfer.class.getDeclaredMethod("preflightReason",FirmwareTransfer.Preflight.class);preflightReason.setAccessible(true);
        Fake low=new Fake();low.allowLowBattery=true;check("".equals(preflightReason.invoke(low.transfer,preflight(1,49,1000,true))));
        check(!"".equals(preflightReason.invoke(low.transfer,preflight(1,-1,1000,true))));
        Fake f=new Fake();f.now=31001;f.current=preflight(1,80,1000,true);check(!f.transfer.start(image(),true)&&f.transfer.status().contains("fresh"));
        f=new Fake();check(f.transfer.stopBeforeStart()&&f.writes.isEmpty()&&!f.transfer.start(image(),true));
        f=engine(20,true);check(!f.transfer.stopBeforeStart()&&f.transfer.state()==FirmwareTransfer.State.TRANSFERRING);
        acknowledge(f,1);check(f.writes.size()==1);f.writes.get(0).accepted.run();check(f.writes.size()==2); // app ACK before Android callback
        f=engine(20,true);int restrictedWrites=f.writes.size();
        FirmwareTransfer.Preflight wrongUnit=new FirmwareTransfer.Preflight("30:31:47:33:13:05",FirmwareImageTest.HW,FirmwareImageTest.SOURCE,80,1000,1,244,true,true,true);
        field(f.transfer,"initial",wrongUnit);f.current=wrongUnit;f.writes.get(0).accepted.run();acknowledge(f,1);
        check(f.transfer.state()==FirmwareTransfer.State.FAILED&&f.writes.size()==restrictedWrites); // release destination pin survives matching substituted initial/current snapshots
        for(int size:new int[]{20,244})for(boolean noResponse:new boolean[]{false,true}){
            f=completed(size,noResponse);f.transfer.onDisconnected(1);check(f.transfer.state()==FirmwareTransfer.State.WAITING_READBACK);
            check(!f.transfer.onReadback(preflight(1,80,1000,true))&&f.transfer.state()==FirmwareTransfer.State.WAITING_READBACK);
            FirmwareTransfer.Preflight verified=new FirmwareTransfer.Preflight("30:31:47:33:13:04",FirmwareImageTest.HW,FirmwareImageTest.TARGET,80,1000,2,244,true,false,true);
            check(f.transfer.onReadback(verified)&&f.transfer.state()==FirmwareTransfer.State.VERIFIED&&f.timers.isEmpty());
        }
        f=firstBlock(20);int start=f.writes.size()-1;byte[] block=f.frame();check(block.length==1032&&f.writes.size()-start==52);
        f=firstBlock(244);start=f.writes.size()-1;check(f.frame().length==1032&&f.writes.size()-start==5);
        f=firstBlock(20);Write old=f.writes.get(f.writes.size()-1);old.accepted.run();f.zero();int count=f.writes.size();old.accepted.run();f.zero();check(f.writes.size()==count); // stale local callback cannot skip a fragment
        f=firstBlock(20);count=f.writes.size();check(f.transfer.onAck(ack(3,0),1)&&f.transfer.state()==FirmwareTransfer.State.FAILED);f.writes.get(count-1).accepted.run();f.zero();check(f.writes.size()==count);
        for(byte[] bad:new byte[][]{{(byte)0xbc},ack(2,0),ack(1,1),new byte[]{(byte)0xbc,1,1,0,(byte)0xbe,0x40,0}}){
            f=engine(20,true);f.frame();check(f.transfer.onAck(bad,1)&&f.transfer.state()==FirmwareTransfer.State.FAILED);
        }
        f=engine(20,true);check(!f.transfer.onAck(ack(1,0),999)&&f.transfer.state()==FirmwareTransfer.State.TRANSFERRING);
        f=engine(20,true);acknowledge(f,1);acknowledge(f,1);check(f.transfer.state()==FirmwareTransfer.State.FAILED); // duplicate reply before local acceptance
        f=engine(20,true);Runnable timeout=f.timers.iterator().next();count=f.writes.size();timeout.run();f.writes.get(0).accepted.run();check(!f.transfer.onAck(ack(1,0),1));f.zero();check(f.writes.size()==count&&f.transfer.state()==FirmwareTransfer.State.FAILED);
        f=engine(20,true);f.frame();f.throwSend=true;acknowledge(f,1);check(f.transfer.state()==FirmwareTransfer.State.FAILED&&f.writes.size()==1);
        f=firstBlock(20);count=f.writes.size();f.current=preflight(2,80,1000,true);f.writes.get(count-1).accepted.run();f.zero();check(f.transfer.state()==FirmwareTransfer.State.FAILED&&f.writes.size()==count);
        f=firstBlock(20);f.transfer.onDisconnected(1);check(f.transfer.state()==FirmwareTransfer.State.FAILED&&!f.transfer.start(image(),true));
        f=engine(20,true);f.transfer.onTransportError(1);check(f.transfer.state()==FirmwareTransfer.State.FAILED);
        f=completed(20,true);f.transfer.onDisconnected(1);check(!f.transfer.onReadback(preflight(2,80,1000,true))&&f.transfer.state()==FirmwareTransfer.State.FAILED);
        f=completed(20,true);f.transfer.onDisconnected(1);f.timers.iterator().next().run();check(f.transfer.state()==FirmwareTransfer.State.FAILED);
        f=engine(20,true);
        while(!f.transfer.transferFinalized()){byte[] frame=f.frame();acknowledge(f,frame[1]&255);}
        check(f.transfer.state()==FirmwareTransfer.State.TRANSFERRING);f.transfer.onDisconnected(1);
        check(f.transfer.state()==FirmwareTransfer.State.WAITING_READBACK); // reboot disconnect may precede its Android write callback
        System.out.println("FirmwareTransfer PASS: preflight/no writes, exact framing/blocks, serialized local+device acknowledgments, stale/error/timeout/disconnect handling and post-reboot identity verification");
    }
}
