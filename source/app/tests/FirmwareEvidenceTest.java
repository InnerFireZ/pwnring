import com.bako.ringlab.*;
import java.nio.file.*;
import java.util.*;

public final class FirmwareEvidenceTest {
    static final String ADDR="30:31:47:33:13:04",HW="RT11C_V1.0",FROM="RT11C_1.04.02_261128",TO="RT11C_1.04.03_261129";
    static FirmwareImage selected;static int checks;
    static void check(boolean b,String why){checks++;if(!b)throw new AssertionError(why);}
    static FirmwareTransfer.Preflight pf(long session,String version){return new FirmwareTransfer.Preflight(ADDR,HW,version,80,1000,session,244,true,true,true);}
    /** Test-only private engine fixture; retired public route must refuse before any write. */
    static FirmwareTransferTest.Fake start(){try{FirmwareTransferTest.Fake p=new FirmwareTransferTest.Fake();p.current=pf(1,FROM);
        check(!p.transfer.startExperimental(selected,true)&&p.writes.isEmpty(),"retired route remains unauthorized");
        Class<?> type=Class.forName("com.bako.ringlab.FirmwareImage$Release");java.lang.reflect.Constructor<?> c=type.getDeclaredConstructors()[0];c.setAccessible(true);
        Object release=c.newInstance(selected.sha256,HW,FROM,TO,20,false);
        for(Object[] pair:new Object[][]{{"initial",p.current},{"image",selected},{"bytes",selected.bytes()},{"release",release},{"state",FirmwareTransfer.State.TRANSFERRING},{"flashStarted",true}})FirmwareTransferTest.field(p.transfer,(String)pair[0],pair[1]);
        java.lang.reflect.Method evidence=FirmwareTransfer.class.getDeclaredMethod("beginEvidence");evidence.setAccessible(true);evidence.invoke(p.transfer);
        java.lang.reflect.Method request=FirmwareTransfer.class.getDeclaredMethod("request",int.class,byte[].class);request.setAccessible(true);request.invoke(p.transfer,1,new byte[0]);return p;
    }catch(Exception failure){throw new AssertionError(failure);}}
    static FirmwareTransferTest.Fake beforeCmd4(){FirmwareTransferTest.Fake p=start();while((p.writes.get(p.cursor).bytes[1]&255)!=4){p.now++;byte[] f=p.frame();p.now++;check(p.transfer.onAck(FirmwareTransfer.frame(f[1]&255,new byte[]{0}),1),"correlated data ACK");}return p;}
    static void acceptOne(FirmwareTransferTest.Fake p){p.now++;FirmwareTransferTest.Write w=p.writes.get(p.cursor++);w.accepted.run();p.zero();}
    static void cmd4(FirmwareTransferTest.Fake p){acceptOne(p);p.now++;check(p.transfer.onAck(FirmwareTransfer.frame(4,new byte[]{0}),1),"successful finalize ACK");}
    static Map<String,Object> finish(FirmwareTransferTest.Fake p,boolean acceptCmd5){if(acceptCmd5)acceptOne(p);p.now++;p.transfer.onDisconnected(1);p.now++;p.current=pf(2,TO);check(p.transfer.onReadback(p.current),"actual engine verifies fresh target readback");return p.transfer.evidence();}
    static boolean bool(Map<String,Object> e,String k){return Boolean.TRUE.equals(e.get(k));}
    static byte[] unhex(String s){byte[] b=new byte[s.length()/2];for(int i=0;i<b.length;i++)b[i]=(byte)Integer.parseInt(s.substring(i*2,i*2+2),16);return b;}
    static int u16(byte[] b,int p){return (b[p]&255)|((b[p+1]&255)<<8);}
    static int crc(byte[] b,int start,int end){int c=65535;for(int i=start;i<end;i++){c^=b[i]&255;for(int j=0;j<8;j++)c=(c>>>1)^((c&1)!=0?0xa001:0);}return c;}
    public static void main(String[] args)throws Exception{
        selected=FirmwareImage.parse(Files.readAllBytes(Paths.get(args[0],"firmware/trial/EXPERIMENTAL_FIRST_BOOT_"+TO+".bin")));
        FirmwareTransferTest.Fake idle=new FirmwareTransferTest.Fake();check(idle.transfer.evidence().isEmpty(),"no transaction identity before authorized start");
        FirmwareTransferTest.Fake p=beforeCmd4();Map<String,Object> early=p.transfer.evidence();UUID.fromString((String)early.get("transaction_id"));check(early.get("package_sha256").equals(selected.sha256)&&early.get("source_firmware").equals(FROM)&&early.get("target_firmware").equals(TO),"engine-retained selected/source identity");check(bool(early,"all_bytes_acked")&&!bool(early,"verified")&&early.get("cmd4_ack_hex")==null,"all bytes ACKed alone is not install proof");
        try{early.put("verified",true);throw new AssertionError("mutable evidence");}catch(UnsupportedOperationException expected){checks++;}
        byte[] ack=FirmwareTransfer.frame(4,new byte[]{0});p.now++;check(p.transfer.onAck(ack,1),"device finalize ACK can precede local callback");check(p.transfer.evidence().get("cmd4_ack_hex")==null&&!bool(p.transfer.evidence(),"cmd5_submitted"),"device ACK alone not accepted finalization proof");acceptOne(p);Map<String,Object> finalized=p.transfer.evidence();check(bool(finalized,"cmd4_ack_success")&&bool(finalized,"cmd5_submitted")&&!bool(finalized,"cmd5_att_accepted"),"cmd4 evidence precedes command5 submission; ATT remains independent");ack[6]=7;check(unhex((String)finalized.get("cmd4_ack_hex"))[6]==0,"raw accepted ACK retained immutably");
        byte[] raw=unhex((String)finalized.get("cmd4_ack_hex"));check(raw.length==7&&(raw[0]&255)==0xbc&&raw[1]==4&&u16(raw,2)==1&&u16(raw,4)==crc(raw,6,7)&&raw[6]==0,"retained actual accepted cmd4 ACK is CRC-valid status0");
        p.transfer.onDisconnected(999);check(!bool(p.transfer.evidence(),"disconnect_observed"),"wrong disconnect session cannot create evidence");
        Map<String,Object> done=finish(p,false);check(bool(done,"verified")&&done.get("state").equals("VERIFIED")&&bool(done,"disconnect_observed")&&!bool(done,"cmd5_att_accepted")&&done.get("readback_session").equals(2L),"disconnect-before-ATT branch records truth and fresh session");
        check(done.get("proof_method").equals("ota_sdk_checksum_and_fresh_dis_readback")&&!bool(done,"full_native_uart_readback")&&!bool(done,"replacement_ring_ready"),"bounded proof labels");
        FirmwareTransferTest.Write late=p.writes.get(p.cursor);late.accepted.run();p.transfer.onDisconnected(1);check(done.equals(p.transfer.evidence()),"late callbacks cannot rewrite verified evidence");check(!bool(early,"verified")&&early.get("cmd4_ack_hex")==null,"old snapshot remains an immutable progress view");
        for(int fault=0;fault<4;fault++){
            p=beforeCmd4();acceptOne(p);byte[] b=FirmwareTransfer.frame(4,new byte[]{(byte)(fault==0?1:0)});
            if(fault==1)b[4]^=1;
            if(fault==2){check(!p.transfer.onAck(b,999),"wrong-session ACK ignored");p.timers.iterator().next().run();}
            else if(fault==3)p.timers.iterator().next().run();else p.transfer.onAck(b,1);
            Map<String,Object> e=p.transfer.evidence();check(p.transfer.state()==FirmwareTransfer.State.FAILED&&!bool(e,"verified")&&!bool(e,"cmd4_ack_success")&&e.get("cmd4_ack_hex")==null&&!bool(e,"cmd5_submitted"),"failed/corrupt/wrong-session/lost cmd4 cannot forge proof");
        }
        p=beforeCmd4();p.throwSend=true;cmd4(p);check(p.transfer.state()==FirmwareTransfer.State.FAILED&&bool(p.transfer.evidence(),"cmd4_ack_success")&&!bool(p.transfer.evidence(),"cmd5_submitted")&&!bool(p.transfer.evidence(),"verified"),"failed command5 submission is not claimed submitted/verified");
        p=beforeCmd4();cmd4(p);acceptOne(p);check(bool(p.transfer.evidence(),"cmd5_att_accepted"),"observed command5 local callback recorded");p.now++;p.transfer.onDisconnected(1);check(!p.transfer.onReadback(pf(1,TO))&&p.transfer.evidence().get("readback_session").equals(-1L),"same-session readback cannot prove boot");check(!p.transfer.onReadback(pf(2,"RT11C_1.04.04_261129"))&&!bool(p.transfer.evidence(),"verified")&&p.transfer.evidence().get("readback_session").equals(-1L),"next candidate is not selected transaction target");
        p=beforeCmd4();cmd4(p);Map<String,Object> accepted=finish(p,true);check(bool(accepted,"cmd5_att_accepted")&&bool(accepted,"verified"),"normal ATT plus fresh readback success retained");
        long start=(Long)accepted.get("started_at_ms"),four=(Long)accepted.get("cmd4_ack_accepted_at_ms"),five=(Long)accepted.get("cmd5_submitted_at_ms"),disconnect=(Long)accepted.get("disconnect_observed_at_ms"),read=(Long)accepted.get("readback_verified_at_ms");check(start<=four&&four<=five&&five<=disconnect&&disconnect<=read,"elapsed observation timestamps are ordered");
        System.out.println("Firmware OTA evidence PASS:"+checks+" checks; retained selected/source identity,immutable snapshots,accepted rawcmd4,cmd5submission/ATT,disconnect-before-ATT,freshreadback and failure/lost/wrong-session/next-target rejection; no authority changes/devices.");
    }
}
