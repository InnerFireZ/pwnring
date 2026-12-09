import com.bako.ringlab.Protocol;
import java.util.Arrays;
public final class ProtocolTest {
    public static void main(String[] args) {
        byte[] hello = new byte[]{0x72,1,1,1,0x48,0x45,0x4c,0x4c,0x4f,0,0,0,0,0,0,(byte)0xe9};
        check(Arrays.equals(hello, Protocol.text("HELLO")), "captured HELLO fixture");
        check(Protocol.valid(hello), "valid checksum"); hello[15] ^= 1;
        check(!Protocol.valid(hello) && !Protocol.valid(new byte[15]), "corrupt/truncated rejection");
        check(Protocol.windows("1337").equals(Arrays.asList("1337 ","337 1","37 13","7 133"," 1337")), "known marquee sequence");
        check(Protocol.windows("1").get(0).equals("1    "), "short-message padding");
        check(Protocol.normalize("héllo\nring").equals("HELLO RING"), "diacritics/whitespace normalization");
        check(Protocol.normalize("x".repeat(100)).length()==80, "message bound");
        check(Protocol.glyph('H')==0x76 && Protocol.glyph('e')==0x79 && Protocol.glyph('W')==0x40, "actual firmware glyphs");
        check(!Protocol.textFirmware("RT11CR_1.01.01_260424") && Protocol.textFirmware("RT11CR_1.01.03_260424"), "rejected M4 version");
        for (String invalid: new String[]{"", "LONGER", "é", "hi\n"}) {
            try { Protocol.text(invalid); throw new AssertionError("accepted invalid text"); }
            catch (IllegalArgumentException expected) {}
        }
        check(Protocol.notificationText(true,"Telegram","Alice","PRIVATE MESSAGE").equals("TELEGRAM"),"app-only excludes title and body");
        check(Protocol.notificationText(false,"Telegram","Alice","Hello").equals("ALICE HELLO"),"message-mode content");
        check(Protocol.notificationText(true,"Mail",null,null).equals("MAIL"),"app-only without message extras");
        check(Protocol.valid(Protocol.frame(0x72,0xf0,1)), "control checksum");
        check(Protocol.text("88",1)[1]==(byte)0x81 && Protocol.text("88",2)[1]==(byte)0x82, "stock indicator selectors");
        check(Protocol.valid(Protocol.text("88",0)), "indicator checksum");
        byte[] lightsOnly=Protocol.text("     ",2);
        check(lightsOnly[1]==(byte)0x82 && Protocol.valid(lightsOnly),"LED-only selector/checksum");
        for(int i=4;i<9;i++)check(Protocol.glyph((char)lightsOnly[i])==0,"LED-only blank glyphs");
        try { Protocol.text("88",3); throw new AssertionError("accepted invalid selector"); } catch(IllegalArgumentException expected) {}
        check(Protocol.textFirmware("RT11CR_1.01.09_260424") && Protocol.controlsFirmware("RT11CR_1.01.09_260424"),"exclusive button firmware");
        for(int mode=0;mode<=3;mode++) {
            byte[] packet=Protocol.buttonMode(mode);
            check(Protocol.valid(packet) && packet[0]==0x72 && packet[1]==(byte)0xf0 && packet[2]==4 && packet[3]==mode,"release/custom/lock mode frame");
        }
        for(int mode:new int[]{-1,4,255}) {
            try { Protocol.buttonMode(mode); throw new AssertionError("accepted invalid button mode"); }
            catch(IllegalArgumentException expected) {}
        }
        check(!Protocol.lowBattery(-1) && Protocol.lowBattery(0) && Protocol.lowBattery(14) && Protocol.lowBattery(15) && !Protocol.lowBattery(16) && !Protocol.lowBattery(101),"ring battery15percent threshold and invalid reading");
        check(Protocol.reconnectDelayMs(0)==3000 && Protocol.reconnectDelayMs(1)==6000 && Protocol.reconnectDelayMs(4)==48000 && Protocol.reconnectDelayMs(5)==60000 && Protocol.reconnectDelayMs(Integer.MAX_VALUE)==60000,"bounded reconnect backoff");
        try { Protocol.reconnectDelayMs(-1); throw new AssertionError("accepted invalid retry"); } catch(IllegalArgumentException expected) {}
        check(Protocol.notificationMask("chat.app","msg","messages",false,false,false)==1,"message green");
        check(Protocol.notificationMask("chat.app",null,"messages",true,false,false)==1,"messaging style fallback");
        check(Protocol.notificationMask("mail.app","email","mail",false,false,false)==0,"messages only excludes email");
        check(Protocol.notificationMask("other.app",null,"misc",false,false,false)==0,"general notifications ignored");
        check(Protocol.notificationMask(Protocol.PROTECT_PACKAGE,null,Protocol.PROTECT_MONITOR_CHANNEL,false,true,false)==0,"Protect monitoring status ignored");
        check(Protocol.notificationMask(Protocol.PROTECT_PACKAGE,"alarm","alerts",false,true,false)==2,"Protect alarm red even if ongoing");
        check(Protocol.notificationMask(Protocol.PROTECT_PACKAGE,null,"alerts",false,false,false)==2,"Protect alert red");
        check(Protocol.notificationMask("dialer.app","missed_call","calls",false,false,false)==2,"missed call red");
        check(Protocol.notificationMask("dialer.app","call","calls",false,true,false)==0,"ongoing call ignored");
        check(Protocol.notificationMask("chat.app","msg","messages",false,false,true)==0,"group summary ignored");
        check(Protocol.notificationMask("com.bako.ringlab","msg","self",true,false,false)==0,"own notifications ignored");
        for(int phase=0;phase<4;phase++) {
            check(Protocol.notificationSelector(false,false,phase)==0,"empty stops both");
            check(Protocol.notificationSelector(true,false,phase)==(phase%2==0?1:0),"green one pulse per second");
            check(Protocol.notificationSelector(false,true,phase)==(phase%2==0?2:0),"red one pulse per second");
            check(Protocol.notificationSelector(true,true,phase)==(phase%2==0?2:1),"both alternate without starvation");
        }
        check(Protocol.standaloneFirmware("RT11CR_1.01.11_260424")&&Protocol.textFirmware("RT11CR_1.01.11_260424")&&Protocol.controlsFirmware("RT11CR_1.01.11_260424"),"standalone firmware compatibility");
        check(Protocol.tunableGestureFirmware("RT11CR_1.01.13_260424")&&Protocol.standaloneFirmware("RT11CR_1.01.13_260424")&&Protocol.controlsFirmware("RT11CR_1.01.13_260424"),"threshold-fix firmware compatibility");
        check(Protocol.tunableGestureFirmware("RT11CR_1.01.15_260424")&&Protocol.textFirmware("RT11CR_1.01.15_260424"),"larger-swipe firmware compatibility");
        check(!Protocol.tunableGestureFirmware("RT11CR_1.01.11_260424")&&!Protocol.tunableGestureFirmware("RT11CR_1.01.14_260424"),"fixed-threshold and stock firmware never expose tuning");
        check(Protocol.hidFirmware("RT11CR_1.02.01_260424") && Protocol.textFirmware("RT11CR_1.02.01_260424"),"exact keyboard candidate identity");
        check(Protocol.controlsFirmware("RT11CR_1.02.01_260424") && !Protocol.tunableGestureFirmware("RT11CR_1.02.01_260424") && !Protocol.standaloneFirmware("RT11CR_1.02.01_260424"),"keyboard-only profile retires mouse gestures but retains normal controls");
        check(Protocol.textFirmware("RT11CR_1.02.02_260424") && Protocol.controlsFirmware("RT11CR_1.02.02_260424") && Protocol.standaloneFirmware("RT11CR_1.02.02_260424"),"working113 recovery retains original controls");
        check(!Protocol.hidFirmware("RT11CR_1.01.13_260424") && !Protocol.hidFirmware("RT11CR_1.02.02_260424"),"old and working recovery firmware cannot use keyboard upload");
        for(int role=0;role<3;role++)for(int level=0;level<10;level++)check(Protocol.authenticatedHidOwner(role,level)==(role==1 && (level==5 || level==8)),"authenticated owner levels only");
        String call=Protocol.alertLabel(2,"missed_call","PRIVATE CALLER");
        String protect=Protocol.alertLabel(2,"alarm","PRIVATE ALERT");
        String green=Protocol.alertLabel(1,"msg","Télegram");
        check(call.equals("CALL MISS") && protect.equals("PROTECT++"),"red labels exclude notification contents");
        check(green.equals("TELEGRAM"),"green label is normalized app name");
        check(Protocol.alertLabel(0,"msg","Ignored").isEmpty(),"ignored notifications have no shortcut label");
        check(Protocol.notificationShortcut(call,green,"").equals("CALL MISS"),"red wins over pending green with forwarding off");
        check(Protocol.notificationShortcut(protect,green,"OLD BODY").equals("PROTECT++"),"Protect beats old forwarded text");
        check(Protocol.notificationShortcut("",green,"OLD BODY").equals("TELEGRAM"),"removing red reveals green app name");
        check(Protocol.notificationShortcut("","","OLD ALERT").equals("OLD ALERT"),"no pending alerts preserves last-forwarded fallback");
        check(Protocol.notificationShortcut("","","").equals("NO ALERT"),"removed alerts and no forwarded history clear shortcut");
        System.out.println("Protocol checks passed: captured packet, checksums, marquee, glyphs and bounds.");
    }
    static void check(boolean value,String name) { if(!value)throw new AssertionError(name); }
}
