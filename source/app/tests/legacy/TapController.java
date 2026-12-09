package com.bako.ringlab;

import java.util.function.Consumer;

/** Fixed native-tap transaction and recovery state; Port serializes actual Bluetooth work. */
public final class TapController {
    public interface Port {
        void send(byte[] frame,Runnable attAck);
        void timeout(Runnable action);
        void changed();
        boolean saveIdleRate(int value);
        boolean saveRecovery(Recovery snapshot);
        boolean clearRecovery();
    }
    public static final class Recovery {
        public final int mode,threshold,extra,rate;
        public Recovery(int mode,int threshold,int extra,int rate) {
            if(!validMode(mode)||threshold<1||threshold>10||extra<0||extra>255||!validRate(rate))throw new IllegalArgumentException("Invalid tap recovery snapshot");
            this.mode=mode;this.threshold=threshold;this.extra=extra;this.rate=rate;
        }
    }
    private static final int FEATURES=0,CONFIG_READ=1,WHO_READ=2,RATE_READ=3,CONFIG_WRITE=4,RATE_WRITE=5;
    private static final String MISSING_IDLE="Idle sensor rate is unknown; restore the ring's stock settings before changing gestures";
    private static final class Pending {
        final int kind,generation;final Consumer<byte[]> done;boolean acked;byte[] reply;
        Pending(int kind,int generation,Consumer<byte[]> done){this.kind=kind;this.generation=generation;this.done=done;}
    }
    private final Port port;
    private Recovery recovery,requested;
    private Pending pending;
    private boolean connected,ready,busy,supported,restoring,rollbackAttempted,blocked;
    private int generation,mode,threshold=1,extra,rate=-1,who=-1,modeFlags,idleRate;
    private String status="Connect your ring to read tap settings";
    private String applyFailure="";

    public TapController(Port port,Recovery recovery){this(port,recovery,-1);}
    public TapController(Port port,Recovery recovery,int savedIdleRate){if(port==null)throw new IllegalArgumentException("Missing tap port");this.port=port;this.recovery=recovery;idleRate=validIdleRate(savedIdleRate)?savedIdleRate:-1;}
    private static boolean validMode(int mode){return mode==0||mode==1||mode==2||mode==4;}
    private static boolean validIdleRate(int rate){return rate==0x32||rate==0x62;}
    private static boolean validRate(int rate){return validIdleRate(rate)||rate==0x74;}
    private boolean allows(int value){return validMode(value)&&(value==0||(modeFlags&value)!=0);}
    public void setConnected(boolean value){
        if(connected==value)return;connected=value;generation++;pending=null;ready=busy=supported=restoring=rollbackAttempted=blocked=false;requested=null;who=rate=-1;
        status=value?"Read tap settings to begin":"Disconnected";port.changed();
    }
    public void refresh(){
        if(!connected||busy||blocked)return;ready=supported=false;busy=true;restoring=rollbackAttempted=false;requested=null;who=rate=-1;modeFlags=0;status="Reading tap settings";port.changed();
        request(Protocol.frame(0x3c),FEATURES,frame->{
            modeFlags=frame[3]&7;
            if((frame[2]&0x80)==0||modeFlags==0){unsupported("Native taps are not supported by this ring");return;}
            readConfig(frameConfig->{
                int readMode=frameConfig[3]&255,readThreshold=frameConfig[4]&255;
                if(!allows(readMode)||readThreshold<1||readThreshold>10){unsupported("The ring returned unsupported tap settings");return;}
                mode=readMode;threshold=readThreshold;extra=frameConfig[5]&255;
                request(Protocol.frame(0xc7,1,0x0f,1),WHO_READ,chip->{
                    who=chip[1]&255;if(who!=0x44){unsupported("The ring sensor does not support this tap experiment");return;}
                    request(Protocol.frame(0xc7,1,0x20,1),RATE_READ,currentRate->{
                        rate=currentRate[1]&255;if(!validRate(rate)){unsupported("The ring sensor settings are not recognized");return;}
                        if(validIdleRate(rate))idleRate=rate;
                        supported=true;
                        if(recovery!=null){
                            if(!allows(recovery.mode)){unsupported("The saved tap mode is not supported by this ring");return;}
                            restoring=rollbackAttempted=true;status="Restoring interrupted tap settings";port.changed();writeAndVerify(recovery);
                        }else{busy=false;ready=validIdleRate(idleRate);status=ready?"Tap settings loaded":MISSING_IDLE;port.changed();}
                    });
                });
            });
        });
    }
    public void apply(int value,int sensitivity){
        if(!connected||!ready||busy||blocked)return;
        if(!allows(value)||sensitivity<1||sensitivity>10){status="Choose a supported mode and sensitivity from one to ten";port.changed();return;}
        boolean idleSaved;try{idleSaved=port.saveIdleRate(idleRate);}catch(RuntimeException error){idleSaved=false;}
        if(!idleSaved){ready=false;status="Could not save the idle sensor setting; no settings changed";port.changed();return;}
        Recovery original=new Recovery(mode,threshold,extra,rate);
        boolean saved;try{saved=port.saveRecovery(original);}catch(RuntimeException error){saved=false;}
        if(!saved){ready=false;status="Could not save recovery information; no settings changed";port.changed();return;}
        recovery=original;requested=new Recovery(value,sensitivity,extra,value==0?idleRate:0x74);ready=false;busy=true;restoring=rollbackAttempted=false;applyFailure="";status="Applying tap settings";port.changed();writeAndVerify(requested);
    }
    private void readConfig(Consumer<byte[]> done){request(Protocol.frame(0x3b,1,1),CONFIG_READ,done);}
    private void writeAndVerify(Recovery target){
        request(Protocol.frame(0x3b,2,1,target.mode,target.threshold,target.extra),CONFIG_WRITE,ack->{
            if((ack[3]&255)!=target.mode||(ack[4]&255)!=target.threshold||(ack[5]&255)!=target.extra){failed("The ring did not confirm the requested tap settings");return;}
            request(Protocol.frame(0xc7,0,0x20,target.rate),RATE_WRITE,noReply->{
                request(Protocol.frame(0xc7,1,0x20,1),RATE_READ,readRate->{
                    rate=readRate[1]&255;
                    if(rate!=target.rate){failed("The sensor rate did not match the requested settings");return;}
                    readConfig(readMode->{
                        if((readMode[3]&255)!=target.mode||(readMode[4]&255)!=target.threshold||(readMode[5]&255)!=target.extra){failed("The tap mode did not match the requested settings");return;}
                        mode=target.mode;threshold=target.threshold;extra=target.extra;requested=null;busy=false;
                        if(validIdleRate(rate))idleRate=rate;
                        boolean cleared;try{cleared=port.clearRecovery();}catch(RuntimeException error){cleared=false;}
                        if(!cleared){try{port.saveRecovery(recovery);}catch(RuntimeException saveError){}}
                        if(cleared){recovery=null;ready=validIdleRate(idleRate);status=ready?(restoring?(applyFailure.isEmpty()?"Previous tap settings restored":applyFailure+". Previous settings restored"):"Tap settings configured"):MISSING_IDLE;}
                        else{ready=false;blocked=true;status="Recovery could not be cleared; reconnect to check tap settings";}
                        restoring=false;port.changed();
                    });
                });
            });
        });
    }
    private void request(byte[] frame,int kind,Consumer<byte[]> done){
        if(!connected)return;
        Pending next=new Pending(kind,++generation,done);pending=next;
        try{
            port.timeout(()->{if(pending==next&&generation==next.generation)failed("Tap settings timed out; refresh to try again");});
            port.send(frame,()->{if(pending!=next||generation!=next.generation||!connected)return;next.acked=true;complete(next);});
        }catch(RuntimeException error){if(pending==next)failed("Android could not send the tap settings request");}
    }
    public boolean onFrame(byte[] frame){
        if(!connected||pending==null||!Protocol.valid(frame))return false;
        Pending current=pending;int command=frame[0]&255;boolean matches;
        switch(current.kind){
            case FEATURES:matches=command==0x3c;break;
            case CONFIG_READ:matches=command==0x3b&&frame[1]==1&&frame[2]==1;break;
            case CONFIG_WRITE:matches=command==0x3b&&frame[1]==2&&frame[2]==1;break;
            case WHO_READ:case RATE_READ:matches=command==0xc7;break;
            default:matches=false;
        }
        if(!matches)return false;current.reply=frame.clone();complete(current);return true;
    }
    private void complete(Pending current){
        if(pending!=current||!current.acked||(current.kind!=RATE_WRITE&&current.reply==null))return;
        pending=null;current.done.accept(current.reply);
    }
    private void unsupported(String reason){supported=false;failed(reason);}
    private void failed(String reason){
        generation++;pending=null;ready=false;
        if(recovery!=null&&supported&&connected&&!restoring&&!rollbackAttempted){
            applyFailure=reason;
            restoring=rollbackAttempted=true;status="Restoring previous tap settings";port.changed();writeAndVerify(recovery);return;
        }
        busy=false;requested=null;blocked=recovery!=null;
        status=blocked?"Recovery is needed. Reconnect your ring to restore tap settings":reason;port.changed();
    }
    public boolean isReady(){return connected&&ready&&!blocked;}
    public boolean isBusy(){return busy;}
    public boolean isSupported(){return supported;}
    public boolean hasRecovery(){return recovery!=null;}
    public int getMode(){return requested!=null&&busy?requested.mode:mode;}
    public int getThreshold(){return requested!=null&&busy?requested.threshold:threshold;}
    public String getStatus(){return status;}
    public int getRate(){return rate;}
    public int getIdleRate(){return idleRate;}
    public int getWho(){return who;}
}
