import com.bako.ringlab.Protocol;
import com.bako.ringlab.TapController;
import java.util.*;

public final class TapControllerTest {
    static final class Sent {final byte[] frame;final Runnable ack;Sent(byte[] frame,Runnable ack){this.frame=frame;this.ack=ack;}}
    static final class Fake implements TapController.Port {
        TapController controller;TapController.Recovery durable;
        final ArrayDeque<Sent> sent=new ArrayDeque<>();final ArrayList<Runnable> timers=new ArrayList<>();
        int mode,threshold=3,extra=9,rate=0x32,who=0x44,bits=7,mutations,saves,clears,activeRateWrites,idleSaves,savedIdleRate=-1;
        boolean gesture=true,reverse,saveFails,clearFails,idleSaveFails;byte[] override;Runnable observer;
        Fake(){this(null);}
        Fake(TapController.Recovery loaded){this(loaded,-1);}
        Fake(TapController.Recovery loaded,int idle){durable=loaded;savedIdleRate=idle;controller=new TapController(this,loaded,idle);}
        public void send(byte[] frame,Runnable ack){check(Protocol.valid(frame),"valid emitted frame");sent.add(new Sent(frame.clone(),ack));}
        public void timeout(Runnable action){timers.add(action);}
        public void changed(){if(observer!=null)observer.run();}
        public boolean saveIdleRate(int value){check(value==0x32||value==0x62,"only known idle rate persisted");idleSaves++;if(idleSaveFails)return false;savedIdleRate=value;return true;}
        public boolean saveRecovery(TapController.Recovery value){check(idleSaves>0||controller.hasRecovery(),"idle rate persisted before new recovery snapshot");saves++;if(saveFails)return false;durable=value;return true;}
        public boolean clearRecovery(){clears++;durable=null;return !clearFails;}
        void refresh(){controller.setConnected(true);controller.refresh();drain();}
        byte[] response(Sent request){
            byte[] b=request.frame;int command=b[0]&255;
            if(command==0x3c)return Protocol.frame(0x3c,0,gesture?0x80:0,bits);
            if(command==0x3b){
                check(b[2]==1,"group1 only");
                if(b[1]==2){check(durable!=null,"baseline durable before mode mutation");mutations++;mode=b[3]&255;threshold=b[4]&255;extra=b[5]&255;return Protocol.frame(0x3b,2,1,mode,threshold,extra);}
                return Protocol.frame(0x3b,1,1,mode,threshold,extra);
            }
            check(command==0xc7,"no unrelated command emitted");
            if(b[1]==0){check(durable!=null&&b[2]==0x20&&((b[3]&255)==0x32||(b[3]&255)==0x62||(b[3]&255)==0x74),"bounded durable sensor mutation");mutations++;rate=b[3]&255;if(rate==0x74)activeRateWrites++;return null;}
            check(b[1]==1&&b[3]==1&&(b[2]==0x0f||b[2]==0x20),"fixed sensor reads");
            return Protocol.frame(0xc7,b[2]==0x0f?who:rate);
        }
        void step(){
            Sent request=sent.remove();byte[] reply=response(request);
            if(override!=null){reply=override;override=null;}
            if(reverse){if(reply!=null)controller.onFrame(reply);request.ack.run();}
            else{request.ack.run();if(reply!=null)controller.onFrame(reply);}
        }
        void drain(){int budget=100;while(!sent.isEmpty()){check(budget-->0,"bounded transaction");step();}}
        void timeout(){timers.get(timers.size()-1).run();}
        void reconnect(){controller.setConnected(false);sent.clear();controller.setConnected(true);controller.refresh();drain();}
    }
    public static void main(String[] args){
        for(int idle:new int[]{0x32,0x62})for(boolean reverse:new boolean[]{false,true}){
            Fake f=new Fake();f.rate=idle;f.reverse=reverse;f.refresh();check(f.controller.isReady()&&f.controller.isSupported()&&f.controller.getWho()==0x44&&f.controller.getRate()==idle&&f.controller.getIdleRate()==idle,"both idle baselines guarded and learned");
            f.controller.apply(2,7);check(f.controller.isBusy()&&f.controller.getMode()==2&&f.controller.getThreshold()==7&&f.saves==1&&f.mutations==0,"requested values and persist before first write");f.drain();
            check(f.controller.isReady()&&f.mode==2&&f.threshold==7&&f.extra==9&&f.rate==0x74&&!f.controller.hasRecovery(),"active mode verified and cleared");
            check(f.savedIdleRate==idle,"idle baseline persisted before activation");
            f.controller.apply(4,5);f.drain();check(f.mode==4&&f.threshold==5&&f.rate==0x74&&f.savedIdleRate==idle,"active profile changes preserve idle baseline");
            f.controller.setConnected(false);f.controller=new TapController(f,f.durable,f.savedIdleRate);f.refresh();check(f.controller.isReady()&&f.controller.getIdleRate()==idle,"cold restart active74 loads persisted idle");
            f.controller.apply(0,4);f.drain();check(f.mode==0&&f.threshold==4&&f.extra==9&&f.rate==idle&&!f.controller.hasRecovery()&&f.savedIdleRate==idle,"off restores exact original idle rate and retains idle preference");
            for(Runnable timer:new ArrayList<>(f.timers))timer.run();check(f.controller.isReady()&&f.sent.isEmpty(),"completed-operation timers stale");
        }
        for(int idle:new int[]{-1,0x74,0x55}){
            Fake missing=new Fake(null,idle);missing.mode=2;missing.rate=0x74;missing.refresh();missing.controller.apply(0,3);
            check(missing.controller.isSupported()&&!missing.controller.isReady()&&!missing.controller.isBusy()&&missing.controller.getIdleRate()==-1&&missing.controller.getStatus().contains("unknown")&&missing.sent.isEmpty()&&missing.mutations==0&&missing.idleSaves==0,"active74 without valid saved idle never guesses Off rate");
        }
        Fake stockActive=new Fake(null,0x32);stockActive.mode=2;stockActive.rate=0x62;stockActive.refresh();stockActive.controller.apply(0,3);stockActive.drain();
        check(stockActive.rate==0x62&&stockActive.savedIdleRate==0x62,"observed stock active62 replaces stale saved32");
        Fake interruptedActive=new Fake(new TapController.Recovery(2,3,9,0x74));interruptedActive.mode=1;interruptedActive.rate=0x74;interruptedActive.refresh();
        check(interruptedActive.mode==2&&interruptedActive.rate==0x74&&!interruptedActive.controller.hasRecovery()&&!interruptedActive.controller.isReady()&&interruptedActive.controller.getIdleRate()==-1,"durable active74 recovery allowed without idle but further changes blocked");
        Fake interruptedIdle=new Fake(new TapController.Recovery(0,3,9,0x62));interruptedIdle.mode=2;interruptedIdle.rate=0x74;interruptedIdle.refresh();
        check(interruptedIdle.mode==0&&interruptedIdle.rate==0x62&&interruptedIdle.controller.isReady()&&interruptedIdle.controller.getIdleRate()==0x62,"durable idle62 recovery establishes exact idle without guessing");
        Fake idleSave=new Fake();idleSave.rate=0x62;idleSave.refresh();idleSave.idleSaveFails=true;idleSave.controller.apply(2,3);
        check(idleSave.sent.isEmpty()&&idleSave.mutations==0&&idleSave.saves==0&&!idleSave.controller.isReady(),"failed idle persistence precedes recovery and all hardware writes");
        for(int issue=0;issue<5;issue++){
            Fake f=new Fake();if(issue==0)f.gesture=false;if(issue==1)f.bits=0;if(issue==2)f.who=0x23;if(issue==3)f.rate=0x55;if(issue==4)f.threshold=0;f.refresh();
            check(!f.controller.isReady()&&!f.controller.isSupported()&&f.mutations==0&&f.saves==0,"unsupported guard never writes");
        }
        Fake limited=new Fake();limited.bits=2;limited.refresh();limited.controller.apply(4,3);check(limited.sent.isEmpty()&&limited.saves==0,"unsupported advertised mode rejected");
        for(int issue=0;issue<2;issue++){
            Fake saved=new Fake(new TapController.Recovery(0,3,9,0x32));saved.mode=2;saved.rate=issue==0?0x74:0x55;if(issue==0)saved.who=0x23;saved.refresh();
            check(!saved.controller.isReady()&&saved.controller.hasRecovery()&&saved.mutations==0,"interrupted recovery also requires supported chip and known rate");
        }
        Fake invalid=new Fake();invalid.refresh();invalid.controller.apply(2,11);check(invalid.sent.isEmpty()&&invalid.saves==0,"sensitivity bounds");
        Fake save=new Fake();save.refresh();save.saveFails=true;save.controller.apply(2,3);check(save.sent.isEmpty()&&save.mutations==0&&!save.controller.isReady(),"save failure never sends settings");

        Fake order=new Fake();order.controller.setConnected(true);order.controller.refresh();Sent features=order.sent.remove();byte[] featureReply=order.response(features);
        check(!order.controller.onFrame(Protocol.frame(0x73,1)),"unrelated packet unhandled");
        check(order.controller.onFrame(featureReply)&&order.sent.isEmpty(),"reply before ACK does not advance");features.ack.run();check(order.sent.size()==1,"ACK completes reversed order");order.drain();

        Fake corrupt=new Fake();corrupt.controller.setConnected(true);corrupt.controller.refresh();Sent first=corrupt.sent.remove();byte[] bad=corrupt.response(first);bad[15]^=1;
        check(!corrupt.controller.onFrame(bad),"corrupt response rejected");first.ack.run();corrupt.timeout();check(!corrupt.controller.isReady()&&corrupt.mutations==0,"corrupt response times out closed");

        Fake stale=new Fake();stale.controller.setConnected(true);stale.controller.refresh();Sent old=stale.sent.remove();Runnable oldTimer=stale.timers.get(0);
        stale.controller.setConnected(false);stale.controller.setConnected(true);stale.controller.refresh();old.ack.run();oldTimer.run();check(stale.sent.size()==1&&stale.controller.isBusy(),"old ACK/timeout cannot affect new generation");stale.drain();

        Fake timeout=new Fake();timeout.refresh();timeout.controller.apply(2,6);Sent partial=timeout.sent.remove();timeout.response(partial);partial.ack.run();timeout.timeout();timeout.drain();
        check(timeout.controller.isReady()&&timeout.mode==0&&timeout.threshold==3&&timeout.extra==9&&timeout.rate==0x32&&!timeout.controller.hasRecovery(),"timed out partial apply rolls back once");
        Fake timeout62=new Fake();timeout62.rate=0x62;timeout62.refresh();timeout62.controller.apply(2,6);Sent partial62=timeout62.sent.remove();timeout62.response(partial62);partial62.ack.run();timeout62.timeout();timeout62.drain();
        check(timeout62.controller.isReady()&&timeout62.mode==0&&timeout62.rate==0x62&&timeout62.savedIdleRate==0x62&&!timeout62.controller.hasRecovery(),"timeout rollback restores exact idle62");
        timeout62.controller.apply(2,6);Sent drop62=timeout62.sent.remove();timeout62.response(drop62);timeout62.controller.setConnected(false);timeout62.sent.clear();timeout62.controller=new TapController(timeout62,timeout62.durable,timeout62.savedIdleRate);timeout62.rate=0x74;timeout62.refresh();
        check(timeout62.controller.isReady()&&timeout62.mode==0&&timeout62.rate==0x62&&!timeout62.controller.hasRecovery(),"cold reconnect interrupted write restores62 baseline");

        Fake mismatch=new Fake();mismatch.refresh();mismatch.controller.apply(2,6);mismatch.step();mismatch.step();mismatch.override=Protocol.frame(0xc7,0x32);mismatch.step();mismatch.drain();
        check(mismatch.mode==0&&mismatch.threshold==3&&mismatch.rate==0x32&&mismatch.controller.isReady(),"rate mismatch verified rollback");
        Fake echo=new Fake();echo.refresh();echo.controller.apply(2,6);echo.step();echo.step();echo.step();echo.override=Protocol.frame(0x3b,1,1,2,5,9);echo.step();echo.drain();
        check(echo.mode==0&&echo.threshold==3&&echo.controller.isReady(),"config readback echo mismatch rolls back");
        check(echo.controller.getStatus().contains("did not match")&&echo.controller.getStatus().contains("restored"),"Apply failure remains visible after successful rollback");
        for(int field=3;field<=5;field++){
            Fake badAck=new Fake();badAck.refresh();badAck.controller.apply(2,6);
            int[] fields={2,6,9};fields[field-3]^=1;badAck.override=Protocol.frame(0x3b,2,1,fields[0],fields[1],fields[2]);badAck.step();badAck.drain();
            check(badAck.activeRateWrites==0&&badAck.mode==0&&badAck.threshold==3&&badAck.extra==9&&badAck.rate==0x32&&badAck.controller.isReady()&&!badAck.controller.hasRecovery(),"write ACK echo mismatch rolls back before active sensor rate");
        }

        Fake failRestore=new Fake();failRestore.refresh();failRestore.controller.apply(2,6);Sent interrupted=failRestore.sent.remove();failRestore.response(interrupted);failRestore.timeout();
        failRestore.sent.clear();failRestore.timeout();check(!failRestore.controller.isBusy()&&!failRestore.controller.isReady()&&failRestore.controller.hasRecovery(),"failed restore latches recovery");
        failRestore.controller.refresh();check(failRestore.sent.isEmpty(),"failed restore does not recurse or retry while connected");failRestore.reconnect();check(failRestore.mode==0&&failRestore.rate==0x32&&!failRestore.controller.hasRecovery(),"reconnect retries durable recovery after guards");

        Fake clear=new Fake();clear.refresh();clear.clearFails=true;clear.controller.apply(2,6);clear.drain();check(clear.mode==2&&clear.controller.hasRecovery()&&clear.durable!=null&&clear.saves==2&&!clear.controller.isReady(),"partial clear commit failure re-saves durable recovery");
        clear.clearFails=false;clear.reconnect();check(clear.mode==0&&clear.rate==0x32&&clear.controller.isReady()&&!clear.controller.hasRecovery(),"clear-failure recovery restores original baseline");

        Fake disconnected=new Fake();disconnected.refresh();disconnected.controller.apply(2,6);Sent pending=disconnected.sent.remove();disconnected.response(pending);disconnected.controller.setConnected(false);pending.ack.run();disconnected.timeout();
        check(disconnected.sent.isEmpty()&&!disconnected.controller.isReady()&&disconnected.durable!=null,"disconnect invalidates pending and retains recovery");
        disconnected.controller=new TapController(disconnected,disconnected.durable);disconnected.refresh();check(disconnected.mode==0&&disconnected.rate==0x32&&!disconnected.controller.hasRecovery(),"new controller restores persisted baseline without replaying requested mode");
        for(int[] value:new int[][]{{3,1,0,0x32},{0,0,0,0x32},{0,11,0,0x32},{0,1,256,0x32},{0,1,0,0x55}}){
            try{new TapController.Recovery(value[0],value[1],value[2],value[3]);throw new AssertionError("invalid recovery accepted");}catch(IllegalArgumentException expected){}
        }
        System.out.println("TapController checks passed: idle32/62 persistence, active74 cold restart guards, exact Off and recovery, reversed ACK/reply, atomic verification, timeouts, stale callbacks and durable reconnect recovery.");
    }
    static void check(boolean value,String label){if(!value)throw new AssertionError(label);}
}
