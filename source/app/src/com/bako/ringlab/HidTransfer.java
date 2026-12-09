package com.bako.ringlab;

import java.util.Arrays;

/** Stop-and-wait HID protocol. Port delivers only the current GATT's frames,
 * and serializes this controller and all callbacks on the service thread. */
public final class HidTransfer {
    public interface Port {
        void send(byte[] frame, Runnable attAccepted);
        void schedule(Runnable action, long delayMs);
        void cancel(Runnable action);
        boolean canQuery();
        boolean canControl();
        default boolean canArm(){return false;}
        void changed();
    }
    public static final int STATUS=0, BEGIN=1, DATA=2, COMMIT=3, ENTER=4, CANCEL=5, EXIT=6, ARM=7, OWNER_CLAIM=8, DISARM=9;
    public static final int RAM=1, VALID_PROFILE=2, HID_MODE=4, SUBSCRIBED=8;
    public static final int AUTHORIZED_HOST=16, OWNER_CLAIMED=32, PAIR_WINDOW=64;
    public static final int ARMED=128;
    public static final int CAP_HID=1, CAP_ACCESSORIES=2, CAP_ARM=4, CAP_AUTO_RETURN=8, CAP_REBOOT=16;
    public static final int THIS_PHONE=1, SEPARATE_HOST=2;
    public static final int MAX_PROFILE=HidScript.HEADER+HidScript.MAX_PROGRAM, CHUNK=7;
    public static final long TIMEOUT_MS=4000;
    private static final int MAX_TOKEN=65535;
    private static final class Pending {
        final int operation, token, expectedOffset;
        boolean accepted;
        byte[] reply, request;
        Runnable timeout;
        Pending(int operation,int token,int expectedOffset) {
            this.operation=operation;this.token=token;this.expectedOffset=expectedOffset;
        }
    }
    private final Port port;
    private Pending pending;
    private boolean connected, busy, statusKnown, armAfterUpload;
    private int disarmMode;
    private int lastToken, flags, coreStatus, securityLevel, role, featureFlags, nextOffset;
    private int totalBytes, acknowledgedBytes, requestedTarget, enteredTarget, completedOperation=-1;
    private byte[] upload;
    private String status="Connect your ring to read HID status";

    public HidTransfer(Port port) { this(port,0); }
    /** Restore the persisted token high-water mark; GATT reconnects may share one BLE ACL. */
    public HidTransfer(Port port,int usedTokens) {
        if(usedTokens<0 || usedTokens>MAX_TOKEN)throw new IllegalArgumentException("Invalid token budget");
        lastToken=usedTokens;
        if(port==null)throw new IllegalArgumentException("Missing HID port");
        this.port=port;
    }
    public void setConnected(boolean value) {
        if(connected==value)return;
        connected=value;clearPending();busy=false;statusKnown=false;upload=null;armAfterUpload=false;disarmMode=0;
        flags=coreStatus=securityLevel=role=featureFlags=nextOffset=0;
        totalBytes=acknowledgedBytes=requestedTarget=enteredTarget=0;completedOperation=-1;
        status=value?"Read HID status to begin":"Disconnected; HID transfer stopped";
        port.changed();
    }
    public boolean refresh() {
        if(busy || !allowed(STATUS) || !tokens(1))return false;
        busy=true;status="Reading HID status";
        return request(STATUS,-1);
    }
    public boolean requestOwnerClaim() {
        if(busy || !allowed(OWNER_CLAIM) || !tokens(1))return false;
        busy=true;completedOperation=-1;status="Requesting physical owner claim";
        return request(OWNER_CLAIM,-1);
    }
    public boolean upload(HidScript.Compiled compiled) {
        return startUpload(compiled,false);
    }
    /** Upload the click-time editor snapshot, then send one correlated ARM. */
    public boolean uploadAndArm(HidScript.Compiled compiled) {
        if(!busy)completedOperation=-1;
        return startUpload(compiled,true);
    }
    private boolean startUpload(HidScript.Compiled compiled,boolean arm) {
        if(busy || !allowed(arm?ARM:BEGIN))return false;
        if(compiled==null){message("Compile a script before uploading");return false;}
        byte[] bytes=compiled.bytes();
        if(bytes.length<HidScript.HEADER || bytes.length>MAX_PROFILE) {
            message("The compiled profile exceeds the ring protocol limit");return false;
        }
        if(!statusKnown || (flags&RAM)==0){message("Read HID status first; ring storage is not ready");return false;}
        if((flags&HID_MODE)!=0){message("Exit HID mode before uploading another script");return false;}
        if(arm && coreStatus==2){message("Stop the running script before uploading and arming");return false;}
        if(!tokens((bytes.length+CHUNK-1)/CHUNK+2+(arm?1:0)))return false;
        armAfterUpload=arm;
        upload=bytes;totalBytes=bytes.length;acknowledgedBytes=0;
        busy=true;completedOperation=-1;status=arm?"Uploading current editor before arming; arm is not confirmed":"Preparing script upload";
        return request(BEGIN,0,bytes.length&255,bytes.length>>>8,1);
    }
    public boolean disarm() {
        if(busy || !allowed(DISARM))return false;
        if(!statusKnown){message("Refresh keyboard status before disarming");return false;}
        if(!tokens(1))return false;
        armAfterUpload=false;disarmMode=flags&HID_MODE;busy=true;completedOperation=-1;
        status="Disarming next-connection execution; waiting for ring acknowledgement";
        return request(DISARM,-1);
    }
    public boolean enter(int target) {
        if(busy || !allowed(ENTER))return false;
        if(target!=THIS_PHONE && target!=SEPARATE_HOST){message("Choose this phone or a separate host");return false;}
        if(!statusKnown || (flags&(RAM|VALID_PROFILE))!=(RAM|VALID_PROFILE)){message("Upload a valid script before entering HID mode");return false;}
        if(!tokens(1))return false;
        requestedTarget=target;busy=true;status="Entering keyboard mode";
        return request(ENTER,-1,target);
    }
    /** Stop may supersede a pending upload/control request; its old callbacks are invalidated. */
    public boolean cancelExecution() {
        if(!allowed(CANCEL) || !tokens(1))return false;
        clearPending();upload=null;armAfterUpload=false;busy=true;status="Cancelling keyboard execution";
        return request(CANCEL,-1);
    }
    public boolean exitMode() {
        if(busy || !allowed(EXIT) || !tokens(1))return false;
        busy=true;status="Leaving keyboard mode";
        return request(EXIT,-1);
    }
    /** Recheck immediately before a queued GATT write; superseded requests must not leave later. */
    public boolean isCurrentRequest(byte[] frame){return connected&&pending!=null&&Arrays.equals(pending.request,frame)&&
            (!(armAfterUpload||pending.operation==ARM||pending.operation==DISARM)||supportsArming());}
    private boolean supportsArming(){try{return connected&&port.canArm();}catch(RuntimeException ignored){return false;}}
    private boolean allowed(int operation) {
        boolean permission=false;
        try { permission=connected && port.canQuery() && (operation==STATUS || operation==OWNER_CLAIM || port.canControl()) &&
                (!(operation==ARM||operation==DISARM||armAfterUpload)||supportsArming()); }
        catch(RuntimeException ignored) { }
        if(!permission) {
            if(busy)failed("HID access changed; transfer stopped");
            else message(!connected?"Connect your ring first":operation==STATUS?"HID status is unavailable for this firmware connection":"An authenticated owner connection is required");
        }
        return permission;
    }
    private boolean tokens(int count) {
        if(count>MAX_TOKEN-lastToken){message("HID request tokens exhausted; a verified new ring session is required");return false;}
        return true;
    }
    private boolean request(int operation,int expectedOffset,int... arguments) {
        if(!allowed(operation)){upload=null;busy=false;return false;}
        if(!tokens(1)){upload=null;busy=false;return false;}
        Pending current=new Pending(operation,++lastToken,expectedOffset);
        byte[] frame=new byte[16];frame[0]=0x72;frame[1]=(byte)0xf3;frame[2]=(byte)operation;
        frame[3]=(byte)current.token;frame[4]=(byte)(current.token>>>8);
        if(arguments.length>10)throw new IllegalArgumentException("Too many HID request arguments");
        for(int i=0;i<arguments.length;i++)frame[5+i]=(byte)arguments[i];
        checksum(frame);current.request=frame.clone();pending=current;
        current.timeout=()->{if(pending==current)failed("HID request timed out; outcome unknown. Refresh before trying again");};
        try {
            port.schedule(current.timeout,TIMEOUT_MS);
            if(pending!=current)return false;
            port.send(frame,()->{
                if(!connected || pending!=current)return;
                current.accepted=true;complete(current);
            });
            port.changed();
            return true;
        } catch(RuntimeException error) {
            if(pending==current)failed("Android could not send the HID request; outcome unknown");
            return false;
        }
    }
    public boolean onFrame(byte[] frame) {
        Pending current=pending;
        if(!connected || current==null || !valid(frame) || (frame[0]&255)!=0x72 || (frame[1]&255)!=0xf4 ||
                (frame[2]&255)!=current.operation || u16(frame,3)!=current.token)return false;
        if((frame[5]&255)>5 || u16(frame,6)>MAX_PROFILE || (frame[8]&255)>5 ||
                ((frame[9]&ARMED)!=0&&!supportsArming()&&(frame[12]&CAP_ARM)==0) || (frame[11]&255)>2 || (frame[12]&~31)!=0 || frame[13]!=0 || frame[14]!=0)return false;
        if(current.reply!=null && !Arrays.equals(current.reply,frame)) {
            failed("Conflicting HID replies; transfer stopped");return true;
        }
        current.reply=frame.clone();complete(current);return true;
    }
    private void complete(Pending current) {
        if(pending!=current || !current.accepted || current.reply==null)return;
        if(!allowed(current.operation))return;
        byte[] reply=current.reply;int result=reply[5]&255,offset=u16(reply,6),reportedFlags=reply[9]&255;
        clearPending();
        flags=reportedFlags;coreStatus=reply[8]&255;securityLevel=reply[10]&255;role=reply[11]&255;featureFlags=reply[12]&255;nextOffset=offset;
        if(result!=0){failed(resultMessage(result));return;}
        if((current.operation==ARM||current.operation==DISARM) &&
                (role!=1 || !(securityLevel==4||securityLevel==5||securityLevel==7||securityLevel==8))){
            failed("The ring did not confirm encrypted owner authorization; arm state is unknown");return;
        }
        if(current.expectedOffset>=0 && offset!=current.expectedOffset) {
            failed("The ring confirmed an unexpected upload offset; transfer stopped");return;
        }
        if((current.operation==BEGIN || current.operation==DATA || current.operation==COMMIT) &&
                ((reportedFlags&RAM)==0 || (reportedFlags&(HID_MODE|ARMED))!=0)) {
            failed("Ring upload state changed unexpectedly; transfer stopped");return;
        }
        switch(current.operation) {
            case BEGIN:case DATA:
                acknowledgedBytes=offset;status="Uploading script · "+offset+" / "+totalBytes+" bytes";
                sendNext();return;
            case COMMIT:
                if((flags&VALID_PROFILE)==0){failed("The ring did not confirm a valid committed script");return;}
                if(armAfterUpload){
                    armAfterUpload=false;upload=null;requestedTarget=SEPARATE_HOST;
                    status="Current editor upload verified; waiting for ARM acknowledgement";
                    request(ARM,-1);return;
                }
                upload=null;status="Script uploaded and verified. Enter HID mode when ready";break;
            case ARM:
                if((flags&(RAM|VALID_PROFILE|HID_MODE|ARMED))!=(RAM|VALID_PROFILE|HID_MODE|ARMED)||coreStatus==2){
                    failed("The ring did not confirm a pending next-connection arm");return;
                }
                enteredTarget=SEPARATE_HOST;status="Arm confirmed for one future HID connection; this acknowledgement does not run the script";break;
            case DISARM:
                if((flags&ARMED)!=0||(flags&HID_MODE)!=disarmMode){failed("The ring did not confirm disarming with keyboard mode unchanged");return;}
                status="Next-connection execution disarmed; keyboard mode is unchanged";break;
            case ENTER:
                if((flags&(RAM|VALID_PROFILE|HID_MODE))!=(RAM|VALID_PROFILE|HID_MODE)) {
                    failed("The ring did not confirm keyboard mode");return;
                }
                enteredTarget=requestedTarget;status="Keyboard mode enabled; execution still requires the ring button";break;
            case OWNER_CLAIM:
                status="Claim requested. Hold the ring button to confirm ownership; status will refresh automatically";
                for(long delay=2000;delay<=60000;delay+=2000)scheduleOwnerRefresh(delay);break;
            case EXIT:
                if((flags&(HID_MODE|ARMED))!=0){failed("The ring did not leave keyboard mode");return;}
                enteredTarget=0;status="HID mode exited";break;
            case CANCEL:
                if(coreStatus==2||(flags&ARMED)!=0){failed("The ring still reports running or armed execution");return;}
                status="Keyboard execution cancelled";break;
            default:status=(flags&ARMED)!=0?"Ring reports a pending next-connection arm":"HID status updated";
        }
        completedOperation=current.operation;busy=false;statusKnown=true;port.changed();
    }
    private void sendNext() {
        if(upload==null){failed("Upload state was lost; start again");return;}
        if(acknowledgedBytes==totalBytes){status="Verifying uploaded script";request(COMMIT,totalBytes);return;}
        int count=Math.min(CHUNK,totalBytes-acknowledgedBytes);
        int[] args=new int[3+count];args[0]=acknowledgedBytes&255;args[1]=acknowledgedBytes>>>8;args[2]=count;
        for(int i=0;i<count;i++)args[3+i]=upload[acknowledgedBytes+i]&255;
        request(DATA,acknowledgedBytes+count,args);
    }
    private void clearPending() {
        Pending old=pending;pending=null;
        if(old!=null && old.timeout!=null)try{port.cancel(old.timeout);}catch(RuntimeException ignored){ }
    }
    private void scheduleOwnerRefresh(long delay) {
        try { port.schedule(()->{if(connected&&!busy&&!encryptedOwner())refresh();},delay); }
        catch(RuntimeException ignored){ }
    }
    private boolean encryptedOwner(){return role==1&&(securityLevel==4||securityLevel==5||securityLevel==7||securityLevel==8);}
    private void failed(String reason) {
        clearPending();upload=null;armAfterUpload=false;busy=false;statusKnown=false;completedOperation=-1;status=reason;port.changed();
    }
    private void message(String value){status=value;port.changed();}
    private static String resultMessage(int result) {
        switch(result) {
            case 1:return "This firmware does not support the HID operation";
            case 2:return "The ring rejected the HID request or profile";
            case 3:return "The ring is busy or the upload is out of order; refresh before trying again";
            case 4:return "The ring denied access; a confirmed owner connection is required";
            case 5:return "The ring could not allocate storage or submit Bluetooth data";
            default:return "Unknown HID error";
        }
    }
    private static int u16(byte[] frame,int at){return (frame[at]&255)|((frame[at+1]&255)<<8);}
    private static void checksum(byte[] frame){int sum=0;for(int i=0;i<15;i++)sum+=frame[i]&255;frame[15]=(byte)sum;}
    private static boolean valid(byte[] frame){if(frame==null || frame.length!=16)return false;int sum=0;for(int i=0;i<15;i++)sum+=frame[i]&255;return (sum&255)==(frame[15]&255);}
    public boolean isBusy(){return busy;}
    public boolean isArming(){return connected&&busy&&(armAfterUpload||(pending!=null&&pending.operation==ARM));}
    public boolean isStatusKnown(){return connected && statusKnown;}
    public int getFlags(){return flags;}
    public int getCoreStatus(){return coreStatus;}
    public int getSecurityLevel(){return securityLevel;}
    public int getRole(){return role;}
    public int getFeatureFlags(){return featureFlags;}
    public boolean hasAccessoryControls(){return statusKnown && (featureFlags&CAP_ACCESSORIES)!=0;}
    public boolean hasArmCapability(){return statusKnown && (featureFlags&CAP_ARM)!=0;}
    public boolean hasAutoReturnCapability(){return statusKnown && (featureFlags&CAP_AUTO_RETURN)!=0;}
    public boolean hasRebootCapability(){return statusKnown && (featureFlags&CAP_REBOOT)!=0;}
    public int getNextOffset(){return nextOffset;}
    public int getTotalBytes(){return totalBytes;}
    public int getAcknowledgedBytes(){return acknowledgedBytes;}
    public int getEnteredTarget(){return enteredTarget;}
    public int getCompletedOperation(){return completedOperation;}
    public int getRemainingTokens(){return MAX_TOKEN-lastToken;}
    public String getStatus(){return status;}
}
