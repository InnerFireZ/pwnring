package com.bako.ringlab;

import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;

/** Serialized QRing OTA. Port callbacks must run on one thread and belong to its GATT session. */
public final class FirmwareTransfer {
    public static final String WRITE_UUID="de5bf72a-d711-4e47-af26-65e3012a5dc7";
    public static final String NOTIFY_UUID="de5bf729-d711-4e47-af26-65e3012a5dc7";
    public enum State { IDLE, TRANSFERRING, WAITING_DISCONNECT, WAITING_READBACK, BENCH_RECONNECT_OBSERVED, VERIFIED, FAILED, CANCELLED }
    public interface Port {
        void send(byte[] fragment,boolean withResponse,Runnable locallyAccepted);
        void schedule(Runnable action,long delayMs);
        void cancel(Runnable action);
        Preflight currentPreflight();
        long nowMs();
        default boolean allowLowBattery(){return false;}
        void changed();
    }
    public static final class Preflight {
        public final String address,hardware,firmware;
        public final int battery,attPayload;
        public final long batteryReadAtMs,sessionId;
        public final boolean servicesVerified,otaSubscribed,normalTrafficStopped;
        public Preflight(String address,String hardware,String firmware,int battery,long batteryReadAtMs,
                         long sessionId,int attPayload,boolean servicesVerified,boolean otaSubscribed,boolean normalTrafficStopped) {
            this.address=address;this.hardware=hardware;this.firmware=firmware;this.battery=battery;
            this.batteryReadAtMs=batteryReadAtMs;this.sessionId=sessionId;this.attPayload=attPayload;
            this.servicesVerified=servicesVerified;this.otaSubscribed=otaSubscribed;this.normalTrafficStopped=normalTrafficStopped;
        }
    }
    private static final class Pending {
        final int command;
        final byte[] frame;
        int sent;
        boolean waitingWrite,allSubmitted,allAccepted;
        byte[] ack;
        Runnable timeout,next;
        Pending(int command,byte[] frame){this.command=command;this.frame=frame;}
    }
    private static final long BENCH_POWER_MAX_AGE_MS=30000;
    private static final int MAX_CMD5_RESENDS=2;
    private static final class BenchPower {
        final String imageSha,address,hardware,firmware;final long session,at;
        BenchPower(FirmwareImage image,Preflight p,long at){imageSha=image.sha256;address=p.address;hardware=p.hardware;firmware=p.firmware;session=p.sessionId;this.at=at;}
    }
    private BenchPower benchPower,usedBenchPower;
    private boolean evidenceComplete(){return state==State.VERIFIED||state==State.BENCH_RECONNECT_OBSERVED;}
    private final Port port;
    private State state=State.IDLE;
    private String status="Choose a ring and reviewed PWNRing firmware";
    private FirmwareImage image;
    private FirmwareImage.Release release;
    private byte[] bytes;
    private Preflight initial;
    private Pending pending;
    private int acknowledgedBytes,blockIndex;
    private boolean flashStarted,finalized;
    private int cmd5Resends;
    // Retained observations also fence the narrow reboot-response error path.
    private String transactionId,cmd4AckHex;
    private long startedAtMs=-1,cmd4AckSession=-1,cmd4AckAtMs=-1,cmd5SubmittedAtMs=-1,cmd5AcceptedAtMs=-1;
    private long disconnectSession=-1,disconnectAtMs=-1,readbackAtMs=-1;
    private boolean cmd4AckSuccess,cmd5Submitted,cmd5Accepted,disconnectObserved;
    private Preflight verifiedReadback;

    public FirmwareTransfer(Port port){if(port==null)throw new IllegalArgumentException("Missing firmware port");this.port=port;}
    public State state(){return state;}
    public String status(){return status;}
    public int acknowledgedBytes(){return acknowledgedBytes;}
    public int totalBytes(){return bytes==null?0:bytes.length;}
    public boolean flashStarted(){return flashStarted;}
    public boolean transferFinalized(){return finalized;}
    /** Immutable snapshot of this engine's selected transaction, never an Activity candidate. */
    public Map<String,Object> evidence() {
        if(transactionId==null||initial==null||image==null)return Collections.emptyMap();
        Map<String,Object> e=new LinkedHashMap<>();
        e.put("schema",1);e.put("transaction_id",transactionId);e.put("state",state.name());
        e.put("address",initial.address);e.put("hardware",initial.hardware);e.put("source_firmware",initial.firmware);
        e.put("target_firmware",image.version);e.put("package_sha256",image.sha256);e.put("package_bytes",bytes.length);
        e.put("start_session",initial.sessionId);e.put("started_at_ms",startedAtMs);e.put("timestamp_domain","elapsedRealtime");
        e.put("acknowledged_bytes",acknowledgedBytes);e.put("all_bytes_acked",acknowledgedBytes==bytes.length);
        e.put("cmd4_ack_hex",cmd4AckHex);e.put("cmd4_ack_session",cmd4AckSession);e.put("cmd4_ack_accepted_at_ms",cmd4AckAtMs);e.put("cmd4_ack_success",cmd4AckSuccess);
        e.put("cmd5_submitted",cmd5Submitted);e.put("cmd5_submitted_at_ms",cmd5SubmittedAtMs);
        e.put("cmd5_att_accepted",cmd5Accepted);e.put("cmd5_att_accepted_at_ms",cmd5AcceptedAtMs);
        e.put("disconnect_observed",disconnectObserved);e.put("disconnect_session",disconnectSession);e.put("disconnect_observed_at_ms",disconnectAtMs);
        e.put("readback_address",verifiedReadback==null?null:verifiedReadback.address);
        e.put("readback_hardware",verifiedReadback==null?null:verifiedReadback.hardware);
        e.put("readback_firmware",verifiedReadback==null?null:verifiedReadback.firmware);
        e.put("readback_session",verifiedReadback==null?-1L:verifiedReadback.sessionId);
        e.put("readback_services_verified",verifiedReadback!=null&&verifiedReadback.servicesVerified);
        e.put("readback_verified_at_ms",usedBenchPower==null?readbackAtMs:-1L);e.put("bench_reconnect_observed_at_ms",usedBenchPower==null?-1L:readbackAtMs);e.put("verified",state==State.VERIFIED);
        e.put("proof_method",usedBenchPower==null?"ota_sdk_checksum_and_fresh_dis_readback":"bench_checksum_and_fresh_reconnect_same_version");
        e.put("power_source",usedBenchPower==null?"fresh_ring_battery":"operator_attested_original_charger");
        e.put("operator_power_attested_at_ms",usedBenchPower==null?-1L:usedBenchPower.at);
        e.put("operator_power_attested_session",usedBenchPower==null?-1L:usedBenchPower.session);
        e.put("power_measured_by_app",false);e.put("initial_battery",initial.battery);e.put("initial_battery_read_at_ms",initial.batteryReadAtMs);
        e.put("bench_reconnect_observed",state==State.BENCH_RECONNECT_OBSERVED);
        e.put("activation_verified",false);e.put("boot_verified",false);
        e.put("full_native_uart_readback",false);e.put("replacement_ring_ready",false);
        return Collections.unmodifiableMap(e);
    }
    private long observedAt(){try{return port.nowMs();}catch(RuntimeException ignored){return -1;}}
    private void beginEvidence(){cmd5Resends=0;try{transactionId=UUID.randomUUID().toString();startedAtMs=observedAt();}catch(RuntimeException ignored){transactionId=null;}}
    private void cmd5Submitted(long at){if(!cmd5Submitted&&!evidenceComplete()){cmd5Submitted=true;cmd5SubmittedAtMs=at;}}
    private static String hex(byte[] b){StringBuilder s=new StringBuilder();for(byte x:b){int v=x&255;s.append("0123456789abcdef".charAt(v>>>4)).append("0123456789abcdef".charAt(v&15));}return s.toString();}
    public boolean start(FirmwareImage selected,boolean confirmed) {return startSelected(selected,confirmed,false);}
    public boolean startExperimental(FirmwareImage selected,boolean confirmed) {return startSelected(selected,confirmed,true);}
    public void clearBenchPowerAttestation(){benchPower=null;}
    private boolean validBenchPower(BenchPower power,FirmwareImage selected,Preflight p) {
        if(power==null||selected==null||p==null||!benchLinkReason(p).isEmpty()||!selected.isExternalPowerBenchFor(p.address,p.hardware,p.firmware))return false;
        long now;try{now=port.nowMs();}catch(RuntimeException error){return false;}
        return now>=power.at&&now-power.at<=BENCH_POWER_MAX_AGE_MS&&power.session==p.sessionId&&
                power.imageSha.equals(selected.sha256)&&power.address.equals(p.address)&&power.hardware.equals(p.hardware)&&power.firmware.equals(p.firmware);
    }
    public boolean hasExternalBenchPowerAttestation(FirmwareImage selected) {
        try {boolean valid=validBenchPower(benchPower,selected,port.currentPreflight());if(!valid)benchPower=null;return valid;}
        catch(RuntimeException error){benchPower=null;return false;}
    }
    private String benchLinkReason(Preflight p) {
        if(p==null||p.address==null||!p.address.matches("[0-9A-F]{2}(:[0-9A-F]{2}){5}")||p.sessionId<0)return "Read the selected ring identity on a current connection";
        if(!p.servicesVerified||!p.otaSubscribed||!p.normalTrafficStopped)return "Firmware services and exclusive transport are not ready";
        if(p.attPayload<20||p.attPayload>244)return "Unsupported negotiated Bluetooth payload";
        return "";
    }
    /** Operator statement only, for one exact opened-ring route/session/attempt. No power measurement. */
    public boolean attestExternalBenchPower(FirmwareImage selected,boolean operatorConfirmed) {
        benchPower=null;
        try {
            Preflight p=port.currentPreflight();
            if(!operatorConfirmed||state!=State.IDLE||flashStarted||selected==null||!benchLinkReason(p).isEmpty()||!selected.isExternalPowerBenchFor(p.address,p.hardware,p.firmware))return false;
            long at=port.nowMs();if(at<0)return false;benchPower=new BenchPower(selected,p,at);return true;
        }catch(RuntimeException error){benchPower=null;return false;}
    }
    private boolean startSelected(FirmwareImage selected,boolean confirmed,boolean experimental) {
        BenchPower power=benchPower;benchPower=null; // Every attempted start consumes the statement before any possible TX.
        if(state!=State.IDLE){status="Start a new verified connection before another firmware attempt";port.changed();return false;}
        if(!confirmed||selected==null){status="Review and confirm a matching firmware release first";port.changed();return false;}
        Preflight current;
        try { current=port.currentPreflight(); }
        catch(RuntimeException error){status="Could not verify the current firmware connection";port.changed();return false;}
        boolean external=experimental&&current!=null&&selected.isExternalPowerBenchFor(current.address,current.hardware,current.firmware);
        String reason=external?benchLinkReason(current):preflightReason(current);
        if(external&&reason.isEmpty()&&!validBenchPower(power,selected,current))reason="A fresh original-charger/DPS-disconnected attestation for this exact bench/session is required";
        FirmwareImage.Release authorized=null;
        if(reason.isEmpty()) {
            if(experimental){authorized=selected.experimentalReleaseFor(current.address,current.hardware,current.firmware);if(authorized==null)reason="This image/ring/source is not authorized for the experimental first boot";}
            else {reason=selected.blockReason(current.address,current.hardware,current.firmware);if(reason.isEmpty())authorized=selected.releaseFor(current.hardware,current.firmware);}
        }
        if(!reason.isEmpty()){status=reason;port.changed();return false;}
        initial=current;image=selected;release=authorized;bytes=image.bytes();usedBenchPower=external?power:null;
        beginEvidence();
        state=State.TRANSFERRING;flashStarted=true;status="Starting firmware transfer";request(1,new byte[0]);return state!=State.FAILED;
    }
    /** Once the first OTA command is submitted, stopping is not a rollback operation. */
    public boolean stopBeforeStart() {
        benchPower=null;
        if(flashStarted){status="Firmware transfer has started; do not disconnect or power off the ring";port.changed();return false;}
        if(state!=State.IDLE)return false;
        state=State.CANCELLED;status="Firmware setup cancelled before any OTA command";port.changed();return true;
    }
    private String preflightReason(Preflight p) {
        if(p==null||p.address==null||!p.address.matches("[0-9A-F]{2}(:[0-9A-F]{2}){5}")||p.sessionId<0)
            return "Read the selected ring identity on a current connection";
        if(!p.servicesVerified||!p.otaSubscribed||!p.normalTrafficStopped)return "Firmware services and exclusive transport are not ready";
        long now=port.nowMs();
        if(p.battery<0||p.battery>100||p.batteryReadAtMs<0||now<p.batteryReadAtMs||now-p.batteryReadAtMs>30000)
            return "A fresh valid ring battery reading is required";
        if(p.battery<50&&!port.allowLowBattery())return "A fresh ring battery reading of at least 50% is required";
        if(p.attPayload<20||p.attPayload>244)return "Unsupported negotiated Bluetooth payload";
        return "";
    }
    private boolean sameConnection() {
        Preflight p=port.currentPreflight();
        return p!=null&&release.matchesAddress(p.address)&&p.sessionId==initial.sessionId&&initial.address.equals(p.address)&&
                initial.hardware.equals(p.hardware)&&initial.firmware.equals(p.firmware)&&
                p.servicesVerified&&p.otaSubscribed&&p.normalTrafficStopped&&p.attPayload>=20&&p.attPayload<=244;
    }
    private void request(int command,byte[] payload) {
        if(!sameConnection()){fail("Ring identity or firmware transport changed; outcome unknown");return;}
        Pending current=new Pending(command,frame(command,payload));pending=current;
        try { armTimeout(current);sendNext(current); }
        catch(RuntimeException error){if(pending==current)fail("Could not schedule firmware transfer safely; outcome unknown");}
    }
    private void armTimeout(Pending current) {
        if(current.timeout!=null)port.cancel(current.timeout);
        current.timeout=new Runnable(){@Override public void run(){
            if(pending==current&&current.timeout==this){
                if(current.command==5&&cmd5Resends<MAX_CMD5_RESENDS)resendReboot();
                else fail("Firmware operation timed out; outcome unknown. Do not retry automatically");
            }
        }};
        port.schedule(current.timeout,current.command==4?35000:20000);
    }
    private void sendNext(Pending current) {
        if(pending!=current||state!=State.TRANSFERRING||current.waitingWrite)return;
        if(!sameConnection()){fail("Firmware connection changed during transfer; outcome unknown");return;}
        int count=Math.min(Math.min(release.fragmentBytes,port.currentPreflight().attPayload),current.frame.length-current.sent);
        byte[] fragment=Arrays.copyOfRange(current.frame,current.sent,current.sent+count);
        current.sent+=count;current.allSubmitted=current.sent==current.frame.length;current.waitingWrite=true;
        final int submittedTo=current.sent;
        final long submittedAt=current.command==5?observedAt():-1;
        boolean withResponse=current.command!=3||!release.dataWithoutResponse;
        try {
            port.send(fragment,withResponse,()->{
                if(current.command==5&&current.allSubmitted&&current.sent==submittedTo&&!evidenceComplete()){
                    cmd5Submitted(submittedAt);
                    if(!cmd5Accepted){cmd5Accepted=true;cmd5AcceptedAtMs=observedAt();}
                }
                if(pending!=current||!current.waitingWrite||current.sent!=submittedTo)return;
                current.waitingWrite=false;
                // DATA delivery progress gets a new write/ACK budget; other command deadlines stay fixed.
                if(current.command==3){
                    try { armTimeout(current); }
                    catch(RuntimeException error){if(pending==current)fail("Could not schedule firmware transfer safely; outcome unknown");return;}
                }
                if(current.allSubmitted){current.allAccepted=true;complete(current);}
                else {current.next=()->{if(pending==current&&current.sent==submittedTo)sendNext(current);};port.schedule(current.next,0);}
            });
            if(current.command==5&&current.allSubmitted)cmd5Submitted(submittedAt);
        } catch(RuntimeException error){if(pending==current)fail("Android could not send firmware data; outcome unknown");}
    }
    public boolean onAck(byte[] ack,long sessionId) {
        if(initial==null||sessionId!=initial.sessionId||ack==null||ack.length==0||(ack[0]&255)!=0xbc)return false;
        Pending current=pending;
        if(state!=State.TRANSFERRING||current==null)return false;
        if(ack.length!=7||FirmwareImage.u16(ack,2)!=1||FirmwareImage.u16(ack,4)!=FirmwareImage.crc(ack,6,7,0xffff)) {
            fail("Corrupt firmware acknowledgment; outcome unknown");return true;
        }
        if(!current.allSubmitted||(ack[1]&255)!=current.command||current.command==5) {
            fail("Unexpected or early firmware acknowledgment; outcome unknown");return true;
        }
        if(current.ack!=null){fail("Duplicate firmware acknowledgment; outcome unknown");return true;}
        current.ack=ack.clone();complete(current);return true;
    }
    private void complete(Pending current) {
        if(pending!=current||!current.allAccepted)return;
        if(current.command==5){
            waitForDisconnect("Reboot requested; waiting for disconnect and firmware readback");return;
        }
        if(current.ack==null)return;
        if(current.ack[6]!=0){fail("Ring rejected firmware command "+current.command+" with status "+(current.ack[6]&255));return;}
        if(current.command==4&&cmd4AckHex==null){cmd4AckHex=hex(current.ack);cmd4AckSession=initial.sessionId;cmd4AckAtMs=observedAt();cmd4AckSuccess=true;}
        clearPending();
        if(current.command==1){
            byte[] info=new byte[9];info[0]=1;put32(info,1,bytes.length);put16(info,5,FirmwareImage.crc(bytes,0,bytes.length,0xffff));put16(info,7,(int)FirmwareImage.sum(bytes,0,bytes.length));request(2,info);
        } else if(current.command==2)sendBlock();
        else if(current.command==3){
            acknowledgedBytes=Math.min(bytes.length,blockIndex*1024);status="Firmware bytes accepted: "+acknowledgedBytes+" / "+bytes.length;
            if(acknowledgedBytes==bytes.length)request(4,new byte[0]);else sendBlock();
        } else if(current.command==4){finalized=true;status="Transfer finalized; requesting reboot";request(5,new byte[0]);}
        port.changed();
    }
    private void sendBlock() {
        int start=blockIndex*1024,count=Math.min(1024,bytes.length-start);blockIndex++;
        byte[] payload=new byte[count+2];put16(payload,0,blockIndex);System.arraycopy(bytes,start,payload,2,count);request(3,payload);
    }
    public boolean onRebootWriteError(long sessionId) {
        Pending current=pending;
        if(initial==null||sessionId!=initial.sessionId||state!=State.TRANSFERRING||!finalized||!cmd4AckSuccess||!cmd5Submitted||
                acknowledgedBytes!=bytes.length||current==null||current.command!=5||!current.allSubmitted||
                !current.waitingWrite||!sameConnection())return false;
        waitForDisconnect("Reboot response unavailable; firmware outcome unknown. Waiting for disconnect and readback");return true;
    }
    private void waitForDisconnect(String message) {
        clearPending();state=State.WAITING_DISCONNECT;status=message;
        Pending waiting=new Pending(5,new byte[0]);pending=waiting;
        waiting.timeout=()->{if(pending==waiting){if(cmd5Resends<MAX_CMD5_RESENDS)resendReboot();else fail("Reboot/disconnect was not observed; firmware outcome unknown");}};
        port.schedule(waiting.timeout,35000);port.changed();
    }
    /** Activation write can miss a flapping link; bounded resends keep the ring from stalling on one dead write. */
    private void resendReboot() {
        cmd5Resends++;
        clearPending();
        if(state==State.WAITING_DISCONNECT)state=State.TRANSFERRING;
        status="Reboot request not confirmed; re-sending activation command "+cmd5Resends+"/"+MAX_CMD5_RESENDS;
        port.changed();
        request(5,new byte[0]);
    }
    public void onDisconnected(long sessionId) {
        if(benchPower!=null&&benchPower.session==sessionId)benchPower=null;
        if(initial==null||sessionId!=initial.sessionId)return;
        if(!disconnectObserved&&!evidenceComplete()){disconnectObserved=true;disconnectSession=sessionId;disconnectAtMs=observedAt();}
        if(finalized&&((state==State.TRANSFERRING&&pending!=null&&pending.command==5&&pending.allSubmitted)||state==State.WAITING_DISCONNECT)) {
            clearPending();state=State.WAITING_READBACK;status="Ring disconnected after reboot request; reconnect and read its hardware/firmware";
            Pending waiting=new Pending(0,new byte[0]);pending=waiting;
            waiting.timeout=()->{if(pending==waiting)fail("Post-reboot readback timed out; firmware is not verified");};
            port.schedule(waiting.timeout,120000);port.changed();
        } else if(state==State.TRANSFERRING||state==State.WAITING_DISCONNECT)fail("Firmware connection lost; outcome unknown. No automatic retry");
    }
    public boolean onReadback(Preflight readback) {
        if(state!=State.WAITING_READBACK)return false;
        if(readback!=null&&readback.sessionId==initial.sessionId)return false;
        if(readback==null||!readback.servicesVerified||readback.sessionId<0||readback.sessionId==initial.sessionId||
                !initial.address.equals(readback.address)||!image.hardware.equals(readback.hardware)||!image.version.equals(readback.firmware)) {
            fail("Post-reboot identity/version did not match; firmware is not verified");return false;
        }
        verifiedReadback=readback;readbackAtMs=observedAt();
        clearPending();
        if(usedBenchPower!=null){state=State.BENCH_RECONNECT_OBSERVED;status="Bench checksum accepted; fresh reconnect after reboot request. Activation and boot remain unproved; UART byte proof is separate.";}
        else{state=State.VERIFIED;status="Rebooted ring reports the expected hardware and firmware version";}
        port.changed();return true;
    }
    public void onTransportError(long sessionId) {
        if(benchPower!=null&&benchPower.session==sessionId)benchPower=null;
        if(initial!=null&&sessionId==initial.sessionId&&(state==State.TRANSFERRING||state==State.WAITING_DISCONNECT))
            fail("Android reported a firmware transport error; outcome unknown");
    }
    private void clearPending() {
        Pending old=pending;pending=null;
        if(old!=null){if(old.timeout!=null)port.cancel(old.timeout);if(old.next!=null)port.cancel(old.next);}
    }
    private void fail(String message){clearPending();state=State.FAILED;status=message;port.changed();}
    public static byte[] frame(int command,byte[] payload) {
        if(command<1||command>5||payload==null||payload.length>1026)throw new IllegalArgumentException("Unexpected OTA command/payload");
        byte[] result=new byte[6+payload.length];result[0]=(byte)0xbc;result[1]=(byte)command;
        put16(result,2,payload.length);put16(result,4,FirmwareImage.crc(payload,0,payload.length,0xffff));System.arraycopy(payload,0,result,6,payload.length);return result;
    }
    private static void put16(byte[] b,int at,int value){b[at]=(byte)value;b[at+1]=(byte)(value>>>8);}
    private static void put32(byte[] b,int at,int value){put16(b,at,value);put16(b,at+2,value>>>16);}
}
