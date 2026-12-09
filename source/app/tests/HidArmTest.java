import com.bako.ringlab.HidScript;
import com.bako.ringlab.HidTransfer;
import java.util.*;

public final class HidArmTest {
    static int checks;
    static void check(boolean b,String why){checks++;if(!b)throw new AssertionError(why);}
    static final class Sent {byte[] frame;Runnable accepted;Sent(byte[] b,Runnable a){frame=b.clone();accepted=a;}}
    static final class Fake implements HidTransfer.Port {
        final HidTransfer hid;final ArrayDeque<Sent> queued=new ArrayDeque<>();final List<byte[]> wire=new ArrayList<>();final Set<Runnable> timers=new HashSet<>();
        boolean capable=true,control=true,query=true;int flags=HidTransfer.RAM|HidTransfer.OWNER_CLAIMED|HidTransfer.VALID_PROFILE,core,offset,total,security=4,role=1,featureFlags,runs;
        Runnable changedHook;
        byte[] bytes=new byte[HidTransfer.MAX_PROFILE];
        Fake(){this(0);}Fake(int used){hid=new HidTransfer(this,used);}
        public boolean canQuery(){return query;}public boolean canControl(){return control;}public boolean canArm(){return capable;}public void changed(){if(changedHook!=null)changedHook.run();}
        public void schedule(Runnable r,long delay){check(delay==4000,"bounded timeout");timers.add(r);}public void cancel(Runnable r){timers.remove(r);}
        public void send(byte[] b,Runnable accepted){check(hid.isCurrentRequest(b),"only exact current capability-bound request");wire.add(b.clone());queued.add(new Sent(b,accepted));}
        void connect(){hid.setConnected(true);check(hid.refresh(),"explicit status");drain();}
        byte[] response(Sent s){int op=s.frame[2]&255;
            switch(op){
                case HidTransfer.BEGIN:total=u16(s.frame,5);offset=0;flags&=~(HidTransfer.VALID_PROFILE|HidTransfer.ARMED);break;
                case HidTransfer.DATA:int n=s.frame[7]&255;check(u16(s.frame,5)==offset,"contiguous upload");System.arraycopy(s.frame,8,bytes,offset,n);offset+=n;break;
                case HidTransfer.COMMIT:check(offset==total,"commit after exact bytes");flags|=HidTransfer.VALID_PROFILE;break;
                case HidTransfer.ARM:for(int i=5;i<15;i++)check(s.frame[i]==0,"ARM has no rename/target payload");check((flags&HidTransfer.HID_MODE)==0,"ARM requires MODEoff");flags|=HidTransfer.HID_MODE|HidTransfer.ARMED;core=1;break;
                case HidTransfer.DISARM:for(int i=5;i<15;i++)check(s.frame[i]==0,"DISARM payload zero");flags&=~HidTransfer.ARMED;break;
                case HidTransfer.CANCEL:flags&=~HidTransfer.ARMED;core=4;break;
                case HidTransfer.EXIT:flags&=~(HidTransfer.ARMED|HidTransfer.HID_MODE);core=0;break;
                case HidTransfer.STATUS:break;
                default:throw new AssertionError("unexpected operation"+op);
            }
            byte[] reply=ack(s,0,offset,core,flags,security,role);reply[12]=(byte)featureFlags;checksum(reply);return reply;
        }
        void step(boolean reverse){Sent s=queued.remove();byte[] a=response(s);if(reverse){check(hid.onFrame(a),"ACK before ATT accepted");s.accepted.run();}else{s.accepted.run();check(hid.onFrame(a),"correlated ACK");}}
        void drain(){int count=500;while(!queued.isEmpty()){check(count-->0,"bounded requests");step(false);}}
        Sent reach(int operation){int count=500;while((queued.peek().frame[2]&255)!=operation){check(count-->0,"reach bounded stage");step(false);}return queued.peek();}
        int arms(){int count=0;for(byte[] b:wire)if((b[2]&255)==HidTransfer.ARM)count++;return count;}
        void timeout(){check(timers.size()==1,"one pending timeout");timers.iterator().next().run();}
    }
    static int u16(byte[] b,int at){return (b[at]&255)|((b[at+1]&255)<<8);}
    static void checksum(byte[] b){int sum=0;for(int i=0;i<15;i++)sum+=b[i]&255;b[15]=(byte)sum;}
    static byte[] ack(Sent s,int result,int offset,int core,int flags,int security,int role){byte[] b=new byte[16];b[0]=0x72;b[1]=(byte)0xf4;b[2]=s.frame[2];b[3]=s.frame[3];b[4]=s.frame[4];b[5]=(byte)result;b[6]=(byte)offset;b[7]=(byte)(offset>>>8);b[8]=(byte)core;b[9]=(byte)flags;b[10]=(byte)security;b[11]=(byte)role;checksum(b);return b;}
    static HidScript.Compiled profile(){return HidScript.compile("PWN_KEYS",HidScript.ANDROID,"STRING current editor\nENTER");}
    static Fake chain(){Fake f=new Fake();f.connect();check(f.hid.uploadAndArm(profile()),"explicit upload+arm accepted");return f;}
    public static void main(String[] args){
        for(boolean reverse:new boolean[]{false,true}){
            Fake f=chain();check(f.hid.isArming()&&f.arms()==0,"upload intent is pending, not an ARM");
            f.reach(HidTransfer.COMMIT);Sent commit=f.queued.remove();byte[] commitAck=f.response(commit);
            if(reverse){f.hid.onFrame(commitAck);check(f.arms()==0&&f.hid.isArming(),"COMMIT app ACK alone cannot arm");commit.accepted.run();}
            else{commit.accepted.run();check(f.arms()==0,"COMMIT ATT alone cannot arm");f.hid.onFrame(commitAck);}
            check(f.arms()==1&&f.hid.isArming(),"one ARM only after correlated verified COMMIT");check(!f.hid.onFrame(commitAck)&&f.arms()==1,"duplicate completed COMMIT cannot send another ARM");check(Arrays.equals(Arrays.copyOf(f.bytes,f.total),profile().bytes()),"current editor/name/target bytes always uploaded");
            check(f.bytes[7]==8&&new String(f.bytes,8,8).equals("PWN_KEYS")&&f.bytes[5]==HidScript.ANDROID,"current temporary name and target replace unknown ring profile");
            Sent arm=f.queued.remove();byte[] armAck=f.response(arm);f.hid.onFrame(armAck);check(f.hid.isBusy()&&f.hid.getCompletedOperation()!=HidTransfer.ARM,"ARM app ACK alone not confirmed");arm.accepted.run();
            check(!f.hid.isArming()&&!f.hid.isBusy()&&f.hid.getCompletedOperation()==HidTransfer.ARM&&(f.hid.getFlags()&HidTransfer.ARMED)!=0&&f.runs==0,"ARM ACK confirms ticket without execution");
            int priorMode=f.flags&HidTransfer.HID_MODE;check(f.hid.disarm(),"explicit owner disarm");f.drain();check((f.hid.getFlags()&HidTransfer.ARMED)==0&&(f.hid.getFlags()&HidTransfer.HID_MODE)==priorMode&&f.hid.getCompletedOperation()==HidTransfer.DISARM,"DISARM clears ticket and keeps MODE");
        }
        for(int stage:new int[]{HidTransfer.BEGIN,HidTransfer.DATA,HidTransfer.COMMIT,HidTransfer.ARM}){
            Fake f=chain();f.reach(stage);Sent old=f.queued.remove();byte[] oldAck=f.response(old);int before=f.arms();check(f.hid.cancelExecution()&&!f.hid.isArming(),"CANCEL supersedes every upload/ARM stage");old.accepted.run();check(!f.hid.onFrame(oldAck),"late superseded ACK ignored");f.drain();check(f.arms()==before&&(f.hid.getFlags()&HidTransfer.ARMED)==0&&f.hid.getCompletedOperation()==HidTransfer.CANCEL,"no stale COMMIT/ARM after cancellation");
        }
        Fake f=chain();f.reach(HidTransfer.COMMIT);Sent old=f.queued.remove();byte[] oldAck=f.response(old);f.hid.onFrame(oldAck);f.hid.cancelExecution();old.accepted.run();f.drain();check(f.arms()==0,"CANCEL between COMMIT ACK and ATT prevents ARM");
        f=chain();f.reach(HidTransfer.COMMIT);old=f.queued.remove();old.accepted.run();f.hid.onFrame(ack(old,0,f.offset,0,HidTransfer.RAM|HidTransfer.OWNER_CLAIMED,4,1));check(!f.hid.isStatusKnown()&&!f.hid.isArming()&&f.arms()==0,"COMMIT without verified profile never arms");
        for(int result:new int[]{1,2,3,4,5}){f=chain();old=f.queued.remove();old.accepted.run();f.hid.onFrame(ack(old,result,0,0,f.flags,4,1));check(!f.hid.isArming()&&f.arms()==0,"upload rejection clears arm intent");}
        f=chain();f.reach(HidTransfer.ARM);old=f.queued.remove();oldAck=f.response(old);old.accepted.run();f.timeout();check(!f.hid.isArming()&&!f.hid.isStatusKnown()&&f.hid.getStatus().contains("unknown"),"lost ARM ACK leaves unknown state");check(!f.hid.onFrame(oldAck),"late ARM ACK cannot claim success");int count=f.wire.size();f.hid.setConnected(false);f.hid.setConnected(true);check(f.wire.size()==count&&f.arms()==1&&!f.hid.isStatusKnown(),"reconnect never retransmits ARM");f.hid.refresh();f.drain();check(f.arms()==1&&(f.hid.getFlags()&HidTransfer.ARMED)!=0&&f.hid.getStatus().contains("pending"),"explicit STATUS can reveal uncertain pending firmware ticket without rearming");
        f=chain();old=f.queued.remove();oldAck=f.response(old);f.hid.setConnected(false);old.accepted.run();check(!f.hid.onFrame(oldAck)&&!f.hid.isArming(),"disconnect invalidates upload chain");f.hid.setConnected(true);check(f.arms()==0&&f.queued.isEmpty(),"no upload or ARM replay on reconnect");
        for(boolean ownerLoss:new boolean[]{false,true}){f=chain();old=f.queued.remove();oldAck=f.response(old);if(ownerLoss)f.control=false;else f.capable=false;check(!f.hid.isCurrentRequest(old.frame)||ownerLoss,"queued ARM-chain request rechecks .04 capability");old.accepted.run();f.hid.onFrame(oldAck);check(!f.hid.isArming()&&f.arms()==0&&!f.hid.isStatusKnown(),"owner/capability loss clears chain before next frame");}
        f=new Fake();f.capable=false;f.connect();count=f.wire.size();check(!f.hid.uploadAndArm(profile())&&!f.hid.disarm()&&f.wire.size()==count,"older firmware cannot issue new operations");f.hid.refresh();old=f.queued.remove();oldAck=ack(old,0,0,1,f.flags|HidTransfer.ARMED|HidTransfer.HID_MODE,4,1);old.accepted.run();check(!f.hid.onFrame(oldAck),"bit80 stays reserved without .04 capability");
        f=new Fake();f.featureFlags=HidTransfer.CAP_HID|HidTransfer.CAP_ACCESSORIES|HidTransfer.CAP_ARM|HidTransfer.CAP_AUTO_RETURN|HidTransfer.CAP_REBOOT;f.connect();check(f.hid.getFeatureFlags()==31&&f.hid.hasAccessoryControls()&&f.hid.hasArmCapability()&&f.hid.hasAutoReturnCapability()&&f.hid.hasRebootCapability(),"status capability bits expose accessories, arm, auto-return, and reboot support");
        f=new Fake();f.control=false;f.connect();count=f.wire.size();check(!f.hid.uploadAndArm(profile())&&!f.hid.disarm()&&f.wire.size()==count,"owner-only mutations");
        f=new Fake();f.flags|=HidTransfer.HID_MODE;f.connect();count=f.wire.size();check(!f.hid.uploadAndArm(profile())&&f.wire.size()==count,"MODEon cannot arm or replace profile");
        f=chain();f.reach(HidTransfer.DATA);old=f.queued.remove();oldAck=f.response(old);f.hid.cancelExecution();old.accepted.run();f.hid.onFrame(oldAck);f.drain();check(f.hid.upload(profile()),"new ordinary upload after cancellation");f.drain();check(f.arms()==0&&!f.hid.isArming(),"new upload cannot inherit cancelled arm intent");
        for(int field:new int[]{0,1,2,3}){f=chain();f.reach(HidTransfer.ARM);old=f.queued.remove();oldAck=f.response(old);if(field==0)oldAck[9]&=~HidTransfer.ARMED;if(field==1)oldAck[8]=2;if(field==2)oldAck[10]=3;if(field==3)oldAck[11]=2;checksum(oldAck);old.accepted.run();f.hid.onFrame(oldAck);check(!f.hid.isStatusKnown()&&!f.hid.isArming()&&f.hid.getCompletedOperation()!=HidTransfer.ARM,"inconsistent/nonowner ARM ACK cannot confirm handoff");}
        f=chain();f.reach(HidTransfer.ARM);f.drain();check(f.hid.disarm(),"disarm test request");old=f.queued.remove();old.accepted.run();f.hid.onFrame(ack(old,0,f.offset,1,f.flags,4,1));check(!f.hid.isStatusKnown()&&f.hid.getCompletedOperation()!=HidTransfer.DISARM,"DISARM ACK retaining ARMED rejected");
        int normal=(profile().bytes().length+HidTransfer.CHUNK-1)/HidTransfer.CHUNK+2;f=new Fake(65535-normal-1);f.connect();count=f.wire.size();check(!f.hid.uploadAndArm(profile())&&f.wire.size()==count,"entire chain reserves extra ARM token before upload");check(f.hid.upload(profile()),"same budget permits ordinary upload");f.drain();check(f.arms()==0,"ordinary upload never inherits arm intent");
        System.out.println("HidArm PASS:"+checks+" checks; fresh editor upload,COMMIT/ARM ACK order,owner/.04/MODE/token gates,cancel/failure/loss/no replay and truthful unknown/disarm state; firmware readiness modeled.");
    }
}
