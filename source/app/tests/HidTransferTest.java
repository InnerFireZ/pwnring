import com.bako.ringlab.HidScript;
import com.bako.ringlab.HidTransfer;
import java.util.*;

public final class HidTransferTest {
    static final class Sent {
        final byte[] frame;final Runnable accepted;
        Sent(byte[] frame,Runnable accepted){this.frame=frame;this.accepted=accepted;}
    }
    static final class Fake implements HidTransfer.Port {
        final HidTransfer controller=new HidTransfer(this);
        final ArrayDeque<Sent> sent=new ArrayDeque<>();
        final ArrayList<Runnable> allTimers=new ArrayList<>();
        final Set<Runnable> activeTimers=new HashSet<>();
        final ArrayList<byte[]> wire=new ArrayList<>();
        boolean query=true,control=true,sendThrows,scheduleThrows,reverse;
        int changes,offset,size,flags=HidTransfer.RAM|HidTransfer.OWNER_CLAIMED,status,role=1,security=3;
        byte[] upload=new byte[HidTransfer.MAX_PROFILE];
        public boolean canQuery(){return query;}
        public boolean canControl(){return control;}
        public void changed(){changes++;}
        public void schedule(Runnable action,long delay){check(delay==4000||(delay>=2000&&delay<=60000&&delay%2000==0),"bounded timeout/poll");if(scheduleThrows)throw new IllegalStateException();activeTimers.add(action);allTimers.add(action);}
        public void cancel(Runnable action){activeTimers.remove(action);}
        public void send(byte[] frame,Runnable accepted){if(sendThrows)throw new IllegalStateException();check(valid(frame),"request checksum");check(controller.isCurrentRequest(frame),"service queue admits each exact current status/upload/control request");wire.add(frame.clone());sent.add(new Sent(frame.clone(),accepted));}
        void connect(){controller.setConnected(true);check(controller.refresh(),"query starts");drain();}
        byte[] response(Sent request) {
            byte[] p=request.frame;int op=p[2]&255;
            check((p[0]&255)==0x72 && (p[1]&255)==0xf3,"request command");
            switch(op) {
                case HidTransfer.BEGIN:
                    size=u16(p,5);check(size>=40 && size<=upload.length && p[7]==1,"begin bounds/version");
                    for(int i=8;i<15;i++)check(p[i]==0,"begin padding");
                    offset=0;flags&=~HidTransfer.VALID_PROFILE;break;
                case HidTransfer.DATA:
                    int count=p[7]&255;check(u16(p,5)==offset && count>=1 && count<=7 && offset+count<=size,"chunk offset/count");
                    for(int i=8+count;i<15;i++)check(p[i]==0,"last chunk padding");
                    System.arraycopy(p,8,upload,offset,count);offset+=count;break;
                case HidTransfer.COMMIT:check(offset==size,"all bytes before commit");flags|=HidTransfer.VALID_PROFILE;break;
                case HidTransfer.ENTER:check(p[5]==1 || p[5]==2,"target");flags|=HidTransfer.HID_MODE;break;
                case HidTransfer.CANCEL:status=4;break;
                case HidTransfer.EXIT:flags&=~HidTransfer.HID_MODE;status=0;break;
                default:check(op==HidTransfer.STATUS || op==HidTransfer.OWNER_CLAIM,"known operation");
            }
            return ack(request,0,offset,status,flags,security,role);
        }
        void step(){Sent request=sent.remove();byte[] reply=response(request);if(reverse){controller.onFrame(reply);request.accepted.run();}else{request.accepted.run();controller.onFrame(reply);}}
        void drain(){int budget=300;while(!sent.isEmpty()){check(budget-->0,"bounded transfer");step();}}
        void timeout(){check(activeTimers.size()==1,"one active timer");activeTimers.iterator().next().run();}
    }
    static byte[] ack(Sent request,int result,int offset,int status,int flags,int security,int role) {
        byte[] b=new byte[16];b[0]=0x72;b[1]=(byte)0xf4;b[2]=request.frame[2];b[3]=request.frame[3];b[4]=request.frame[4];
        b[5]=(byte)result;b[6]=(byte)offset;b[7]=(byte)(offset>>>8);b[8]=(byte)status;b[9]=(byte)flags;b[10]=(byte)security;b[11]=(byte)role;checksum(b);return b;
    }
    static void checksum(byte[] b){int sum=0;for(int i=0;i<15;i++)sum+=b[i]&255;b[15]=(byte)sum;}
    static boolean valid(byte[] b){byte[] copy=b.clone();checksum(copy);return b.length==16 && Arrays.equals(b,copy);}
    static int u16(byte[] p,int at){return (p[at]&255)|((p[at+1]&255)<<8);}
    static void check(boolean value,String why){if(!value)throw new AssertionError(why);}
    static HidScript.Compiled profile(int count){StringBuilder s=new StringBuilder("STRING ");for(int i=0;i<count;i++)s.append('a');return HidScript.compile("ORBIT_KEYS",HidScript.LINUX,s.toString());}
    public static void main(String[] args) {
        for(int count:new int[]{1,255,500,512})for(boolean reverse:new boolean[]{false,true}) {
            Fake f=new Fake();f.reverse=reverse;f.connect();HidScript.Compiled p=profile(count);
            check(f.controller.upload(p),"upload starts");f.drain();
            check(!f.controller.isBusy() && f.controller.isStatusKnown(),"upload completes");
            check(f.controller.getAcknowledgedBytes()==p.bytes().length && f.controller.getTotalBytes()==p.bytes().length,"progress reflects all committed bytes");
            check(Arrays.equals(Arrays.copyOf(f.upload,f.size),p.bytes()),"wire reconstructs exact immutable profile");
            check(f.controller.getCompletedOperation()==HidTransfer.COMMIT && (f.controller.getFlags()&HidTransfer.HID_MODE)==0,"commit does not enter");
            Set<Integer> tokens=new HashSet<>();for(byte[] frame:f.wire)check(tokens.add(u16(frame,3)),"no duplicate tokens");
            check(f.activeTimers.isEmpty(),"completed timers cancelled");
            for(Runnable timer:f.allTimers)timer.run();check(!f.controller.isBusy() && f.sent.isEmpty(),"old timeouts do nothing");
            check(f.controller.enter(HidTransfer.SEPARATE_HOST),"explicit enter");f.drain();
            check(f.controller.getEnteredTarget()==2 && f.controller.getCompletedOperation()==4,"enter acknowledged");
            check(!f.controller.upload(p),"upload forbidden in mode");
            check(f.controller.cancelExecution(),"explicit cancel");f.drain();check(f.controller.getCoreStatus()==4,"cancelled snapshot");
            check(f.controller.exitMode(),"explicit exit");f.drain();check((f.controller.getFlags()&4)==0 && f.controller.getEnteredTarget()==0,"exit acknowledged");
        }
        Fake owner=new Fake();owner.control=false;owner.connect();check(owner.controller.isStatusKnown(),"status allowed before owner");
        check(!owner.controller.upload(profile(1)) && !owner.controller.enter(1) && !owner.controller.cancelExecution() && !owner.controller.exitMode(),"all mutations gated by port owner authorization");
        check(owner.controller.requestOwnerClaim(),"pre-owner may request physical claim");owner.drain();
        check(owner.controller.getCompletedOperation()==8 && !owner.control,"claim request does not grant owner rights");
        Fake ownerPoll=new Fake();ownerPoll.control=false;ownerPoll.role=0;ownerPoll.security=4;ownerPoll.flags=HidTransfer.RAM|HidTransfer.PAIR_WINDOW;ownerPoll.connect();
        check(ownerPoll.controller.requestOwnerClaim(),"owner claim starts");ownerPoll.drain();
        check(ownerPoll.activeTimers.size()==30,"owner status polls every two seconds for the sixty-second confirmation window");
        ownerPoll.role=1;ownerPoll.flags=HidTransfer.RAM|HidTransfer.OWNER_CLAIMED;
        ownerPoll.activeTimers.iterator().next().run();ownerPoll.drain();
        check(ownerPoll.controller.getRole()==1&&ownerPoll.controller.getSecurityLevel()==4,"claim confirmation is refreshed automatically");
        owner.query=false;check(!owner.controller.refresh(),"identity/capability query guard");
        Fake fresh=new Fake();fresh.controller.setConnected(true);check(!fresh.controller.upload(profile(1)),"upload requires RAM status");
        check(!fresh.controller.enter(1),"enter requires valid profile status");fresh.connect();check(!fresh.controller.upload(null),"null compiled input");
        check(!fresh.controller.enter(9),"target bounds");

        Fake order=new Fake();order.controller.setConnected(true);order.controller.refresh();Sent first=order.sent.remove();byte[] good=order.response(first);
        check(order.controller.onFrame(good) && order.controller.isBusy(),"application ACK alone does not advance");
        check(order.controller.onFrame(good),"identical duplicate before ATT accepted");first.accepted.run();check(!order.controller.isBusy(),"ATT plus application ACK completes");
        check(!order.controller.onFrame(good),"completed ACK stale");
        order.controller.refresh();Sent second=order.sent.remove();second.accepted.run();
        check(order.controller.isBusy(),"ATT alone does not advance");check(!order.controller.onFrame(good),"old token rejected");
        byte[] wrong=order.response(second);wrong[2]=5;checksum(wrong);check(!order.controller.onFrame(wrong),"wrong op rejected");
        wrong=order.response(second);wrong[15]^=1;check(!order.controller.onFrame(wrong),"bad checksum rejected");
        for(int[] field:new int[][]{{5,6},{8,6},{9,128},{11,3},{12,32},{13,1},{14,1},{6,255},{7,255}}) {
            wrong=order.response(second);wrong[field[0]]=(byte)field[1];checksum(wrong);
            // Low offset255 alone is in range and valid for a status query.
            if(field[0]==6)continue;
            check(!order.controller.onFrame(wrong),"malformed ACK bounds/reserved");
        }
        check(order.controller.onFrame(order.response(second)),"valid pending ACK still completes");

        Fake timeout=new Fake();timeout.connect();timeout.controller.upload(profile(1));Sent begin=timeout.sent.remove();begin.accepted.run();timeout.timeout();
        check(!timeout.controller.isBusy() && !timeout.controller.isStatusKnown() && timeout.sent.isEmpty(),"timeout aborts without retries");
        check(!timeout.controller.onFrame(timeout.response(begin)),"late reply rejected");
        check(!timeout.controller.enter(1) && !timeout.controller.upload(profile(1)),"unknown outcome requires refresh");
        Fake disconnect=new Fake();disconnect.connect();disconnect.controller.upload(profile(1));Sent pending=disconnect.sent.remove();
        disconnect.controller.setConnected(false);pending.accepted.run();for(Runnable timer:disconnect.allTimers)timer.run();
        check(!disconnect.controller.onFrame(disconnect.response(pending)) && disconnect.sent.isEmpty() && !disconnect.controller.isBusy(),"disconnect kills callbacks and frames");
        disconnect.controller.setConnected(true);check(disconnect.sent.isEmpty() && !disconnect.controller.isStatusKnown(),"reconnect does not resume");

        Fake conflict=new Fake();conflict.controller.setConnected(true);conflict.controller.refresh();Sent c=conflict.sent.remove();byte[] reply=conflict.response(c);
        conflict.controller.onFrame(reply);reply[10]++;checksum(reply);conflict.controller.onFrame(reply);
        check(!conflict.controller.isBusy() && !conflict.controller.isStatusKnown(),"conflicting same-token replies abort");c.accepted.run();
        for(int result=1;result<=5;result++) {
            Fake f=new Fake();f.connect();f.controller.upload(profile(1));Sent b=f.sent.remove();b.accepted.run();
            f.controller.onFrame(ack(b,result,0,0,f.flags,3,1));check(!f.controller.isBusy() && !f.controller.isStatusKnown() && f.sent.isEmpty(),"device result error stops");
        }
        Fake offset=new Fake();offset.connect();offset.controller.upload(profile(1));offset.step();Sent data=offset.sent.remove();data.accepted.run();
        offset.controller.onFrame(ack(data,0,1,0,offset.flags,3,1));check(!offset.controller.isBusy() && !offset.controller.isStatusKnown() && offset.sent.isEmpty(),"unexpected ACK offset aborts");
        Fake revoked=new Fake();revoked.connect();revoked.controller.upload(profile(1));Sent begun=revoked.sent.remove();revoked.control=false;
        begun.accepted.run();revoked.controller.onFrame(revoked.response(begun));check(revoked.sent.isEmpty() && !revoked.controller.isBusy(),"revocation before next chunk aborts");
        for(boolean schedule:new boolean[]{false,true}) {
            Fake f=new Fake();f.connect();f.sendThrows=!schedule;f.scheduleThrows=schedule;
            check(!f.controller.upload(profile(1)) && !f.controller.isBusy() && f.activeTimers.isEmpty(),"Port failure aborts and cancels timer");
        }
        Fake stop=new Fake();stop.connect();stop.controller.upload(profile(1));Sent old=stop.sent.remove();check(stop.controller.cancelExecution(),"stop can supersede upload");
        old.accepted.run();check(!stop.controller.onFrame(stop.response(old)),"superseded ACK cannot continue upload");stop.drain();
        check(stop.controller.getCompletedOperation()==5 && !stop.controller.isBusy() && stop.sent.isEmpty(),"only stop completes");
        Fake commit=new Fake();commit.connect();commit.controller.upload(profile(1));
        while((commit.sent.peek().frame[2]&255)!=HidTransfer.COMMIT)commit.step();
        Sent last=commit.sent.remove();last.accepted.run();commit.controller.onFrame(ack(last,0,commit.offset,0,HidTransfer.RAM,3,1));
        check(!commit.controller.isStatusKnown() && !commit.controller.isBusy(),"commit requires valid-profile flag");
        Fake tokens=new Fake();tokens.controller.setConnected(true);
        for(int i=0;i<65535;i++){
            if(tokens.controller.getRemainingTokens()==227){int sent=tokens.wire.size();check(!tokens.controller.upload(profile(512)) && tokens.wire.size()==sent && tokens.controller.getRemainingTokens()==227,"full upload preflights token budget");}
            check(tokens.controller.refresh(),"available token");tokens.drain();
        }
        check(tokens.controller.getRemainingTokens()==0 && !tokens.controller.refresh() && !tokens.controller.upload(profile(1)),"no token reuse");
        tokens.controller.setConnected(false);tokens.controller.setConnected(true);check(!tokens.controller.refresh(),"new GATT cannot reuse tokens on a shared ACL");
        HidTransfer restored=new HidTransfer(tokens,65534);restored.setConnected(true);check(restored.getRemainingTokens()==1,"persisted token high-water restored");
        System.out.println("HidTransfer PASS: 16-bit tokens, exact chunks, owner gates, app+ATT ACK order, no auto-enter/resume, timeout/stale/error/revocation handling and token exhaustion");
    }
}
