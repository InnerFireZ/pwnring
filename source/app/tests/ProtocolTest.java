import com.bako.ringlab.Protocol;
import java.util.Arrays;
public final class ProtocolTest {
    public static void main(String[] args) {
        check(Protocol.normalRingName("R11C_1304")&&Protocol.normalRingName("r11c_abcd")&&!Protocol.normalRingName("ORBIT_KEYS"),"normal-name pattern is model-wide, not ring-specific");
        check(Protocol.supportedDevice("RT11C_V1.0",Protocol.R11C_HID_FIRMWARE),"reserved R11C firmware identity");
        for(String hardware:new String[]{null,"RT11C_V1.0","RT11CR_V1.0","unknown"})
            for(String firmware:new String[]{null,"RT11C_1.00.12_250610","RT11C_1.00.17_251215","RT11CR_1.02.01_260424","RT11CR_1.03.07_260424","RT11C_1.04.02_251215","RT11C_1.04.03_261128",Protocol.R11C_HID_FIRMWARE,Protocol.R11C_HID_FIRMWARE_02,Protocol.R11C_HID_FIRMWARE_03,Protocol.R11C_HID_FIRMWARE_04})
                check(Protocol.supportedDevice(hardware,firmware)==("RT11C_V1.0".equals(hardware)&&(Protocol.R11C_HID_FIRMWARE.equals(firmware)||Protocol.R11C_HID_FIRMWARE_02.equals(firmware)||Protocol.R11C_HID_FIRMWARE_03.equals(firmware)||Protocol.R11C_HID_FIRMWARE_04.equals(firmware))),"stock, retired, mixed-hardware and unknown firmware cannot enable controls");
        check(Protocol.hidFirmware(Protocol.R11C_HID_FIRMWARE)&&Protocol.textFirmware(Protocol.R11C_HID_FIRMWARE)&&Protocol.controlsFirmware(Protocol.R11C_HID_FIRMWARE)&&!Protocol.tunableGestureFirmware(Protocol.R11C_HID_FIRMWARE),"R11C keyboard/text/LED protocol without gesture initialization");
        check(Protocol.hidFirmware(Protocol.R11C_HID_FIRMWARE_02)&&Protocol.textFirmware(Protocol.R11C_HID_FIRMWARE_02)&&Protocol.controlsFirmware(Protocol.R11C_HID_FIRMWARE_02)&&!Protocol.tunableGestureFirmware(Protocol.R11C_HID_FIRMWARE_02),"exact R11C .02 keyboard/text/LED identity");
        check(Protocol.hidFirmware(Protocol.R11C_HID_FIRMWARE_03)&&Protocol.textFirmware(Protocol.R11C_HID_FIRMWARE_03)&&Protocol.controlsFirmware(Protocol.R11C_HID_FIRMWARE_03)&&!Protocol.tunableGestureFirmware(Protocol.R11C_HID_FIRMWARE_03),"exact R11C .03 keyboard/text/LED identity");
        check(Protocol.hidFirmware(Protocol.R11C_HID_FIRMWARE_04)&&Protocol.textFirmware(Protocol.R11C_HID_FIRMWARE_04)&&Protocol.controlsFirmware(Protocol.R11C_HID_FIRMWARE_04)&&!Protocol.tunableGestureFirmware(Protocol.R11C_HID_FIRMWARE_04),"exact R11C .04 keyboard/text/LED identity");
        check(Protocol.accessoryFirmware(Protocol.ACCESSORY_FIRMWARE_25)&&Protocol.textFirmware(Protocol.ACCESSORY_FIRMWARE_25)&&Protocol.controlsFirmware(Protocol.ACCESSORY_FIRMWARE_25)&&!Protocol.hidFirmware(Protocol.ACCESSORY_FIRMWARE_25)&&!Protocol.supportsHidArm(Protocol.ACCESSORY_FIRMWARE_25),"FW25 keeps accessories without claiming HID");
        check(Protocol.accessoryFirmware(Protocol.ACCESSORY_FIRMWARE_28)&&Protocol.hidFirmware(Protocol.ACCESSORY_FIRMWARE_28)&&Protocol.supportedDevice(Protocol.HARDWARE,Protocol.ACCESSORY_FIRMWARE_28)&&Protocol.supportsHidArm(Protocol.ACCESSORY_FIRMWARE_28)&&!Protocol.supportsReboot(Protocol.ACCESSORY_FIRMWARE_28),"FW28 keeps the complete HID protocol without claiming reboot support");
        check(Protocol.accessoryFirmware(Protocol.ACCESSORY_FIRMWARE)&&Protocol.hidFirmware(Protocol.ACCESSORY_FIRMWARE)&&Protocol.supportedDevice(Protocol.HARDWARE,Protocol.ACCESSORY_FIRMWARE)&&Protocol.supportsHidArm(Protocol.ACCESSORY_FIRMWARE)&&Protocol.supportsReboot(Protocol.ACCESSORY_FIRMWARE),"FW29 exposes HID handoff and reboot");
        check(Protocol.accessoryFirmware(Protocol.ACCESSORY_FIRMWARE_30)&&Protocol.hidFirmware(Protocol.ACCESSORY_FIRMWARE_30)&&Protocol.supportedDevice(Protocol.HARDWARE,Protocol.ACCESSORY_FIRMWARE_30)&&Protocol.supportsHidArm(Protocol.ACCESSORY_FIRMWARE_30)&&Protocol.supportsReboot(Protocol.ACCESSORY_FIRMWARE_30)&&Protocol.supportsHidAutoReturn(Protocol.ACCESSORY_FIRMWARE_30),"FW30 exposes auto-return HID and reboot");
        check(Protocol.accessoryFirmware(Protocol.ACCESSORY_FIRMWARE_31)&&Protocol.hidFirmware(Protocol.ACCESSORY_FIRMWARE_31)&&Protocol.supportedDevice(Protocol.HARDWARE,Protocol.ACCESSORY_FIRMWARE_31)&&Protocol.supportsHidArm(Protocol.ACCESSORY_FIRMWARE_31),"FW31 uses the custom firmware family and live capability reply");
        check(Protocol.accessoryFirmware(Protocol.ACCESSORY_FIRMWARE_41)&&Protocol.hidFirmware(Protocol.ACCESSORY_FIRMWARE_41)&&Protocol.supportedDevice(Protocol.HARDWARE,Protocol.ACCESSORY_FIRMWARE_41)&&Protocol.supportsHidArm(Protocol.ACCESSORY_FIRMWARE_41)&&Protocol.supportsReboot(Protocol.ACCESSORY_FIRMWARE_41)&&Protocol.supportsHidAutoReturn(Protocol.ACCESSORY_FIRMWARE_41),"FW41 exposes the hardware-proven HID return and reboot path");
        check(Protocol.accessoryFirmware(Protocol.ACCESSORY_FIRMWARE_45)&&Protocol.hidFirmware(Protocol.ACCESSORY_FIRMWARE_45)&&Protocol.supportedDevice(Protocol.HARDWARE,Protocol.ACCESSORY_FIRMWARE_45)&&Protocol.supportsHidArm(Protocol.ACCESSORY_FIRMWARE_45)&&Protocol.supportsReboot(Protocol.ACCESSORY_FIRMWARE_45)&&Protocol.supportsHidAutoReturn(Protocol.ACCESSORY_FIRMWARE_45),"FW45 exposes the tested universal HID release path");
        check(Protocol.accessoryFirmware(Protocol.ACCESSORY_FIRMWARE_42)&&Protocol.hidFirmware(Protocol.ACCESSORY_FIRMWARE_42)&&Protocol.supportedDevice(Protocol.HARDWARE,Protocol.ACCESSORY_FIRMWARE_42)&&Protocol.supportsHidArm(Protocol.ACCESSORY_FIRMWARE_42)&&Protocol.supportsReboot(Protocol.ACCESSORY_FIRMWARE_42)&&Protocol.supportsHidAutoReturn(Protocol.ACCESSORY_FIRMWARE_42),"FW42 exposes the tested universal HID release path");
        check(Protocol.accessoryFirmware(Protocol.ACCESSORY_FIRMWARE_48)&&Protocol.hidFirmware(Protocol.ACCESSORY_FIRMWARE_48)&&Protocol.supportedDevice(Protocol.HARDWARE,Protocol.ACCESSORY_FIRMWARE_48)&&Protocol.supportsHidArm(Protocol.ACCESSORY_FIRMWARE_48)&&Protocol.supportsReboot(Protocol.ACCESSORY_FIRMWARE_48)&&Protocol.supportsHidAutoReturn(Protocol.ACCESSORY_FIRMWARE_48),"FW48 exposes the display-wire fix on the proven HID path");
        check(!Protocol.supportsHidAutoReturn(Protocol.ACCESSORY_FIRMWARE)&&!Protocol.supportsHidAutoReturn(null),"auto-return remains limited to proven firmware identities");
        for(String fw:new String[]{null,"RT11C_1.04.02_251215","RT11C_1.04.03_261128","RT11C_1.04.02_261129","RT11C_1.04.02_261128 ","RT11C_1.04.02_261128-extra"})
            check(!Protocol.hidFirmware(fw)&&!Protocol.textFirmware(fw)&&!Protocol.controlsFirmware(fw),"unlisted versions and malformed identities stay rejected");
        byte[] hello = new byte[]{0x72,1,1,1,0x48,0x45,0x4c,0x4c,0x4f,0,0,0,0,0,0,(byte)0xe9};
        check(Arrays.equals(hello, Protocol.text("HELLO")), "captured HELLO fixture");
        check(Protocol.valid(hello), "valid checksum"); hello[15] ^= 1;
        check(!Protocol.valid(hello) && !Protocol.valid(new byte[15]), "corrupt/truncated rejection");
        check(Protocol.windows("1337").equals(Arrays.asList("1337 ","337 1","37 13","7 133"," 1337")), "known marquee sequence");
        check(Protocol.windows("1").get(0).equals("1    "), "short-message padding");
        check(Protocol.normalize("héllo\nring").equals("HELLO RING"), "diacritics/whitespace normalization");
        check(Protocol.normalize("x".repeat(100)).length()==25, "message bound");
        check(Protocol.glyph('H')==0x76 && Protocol.glyph('e')==0x79 && Protocol.glyph('W')==0x40, "actual firmware glyphs");
        check(!Protocol.textFirmware("RT11CR_1.01.01_260424") && Protocol.textFirmware("RT11CR_1.01.03_260424"), "rejected M4 version");
        for (String invalid: new String[]{"", "LONGER", "é", "hi\n"}) {
            try { Protocol.text(invalid); throw new AssertionError("accepted invalid text"); }
            catch (IllegalArgumentException expected) {}
        }
        check(Protocol.notificationText("Telegram").equals("TELEGRAM"),"app-only excludes title and body");
        check(Protocol.notificationText(" Mail ").equals("MAIL"),"notification label trims app name");
        check(Protocol.notificationText("Mail").equals("MAIL"),"app-only without message extras");
        check(Protocol.valid(Protocol.frame(0x72,0xf0,1)), "control checksum");
        byte[] reboot=Protocol.reboot();
        check(Protocol.valid(reboot)&&reboot[0]==0x72&&reboot[1]==(byte)0xf6&&reboot[15]==0x68,"FW29 reboot frame checksum");
        for(int i=2;i<15;i++)check(reboot[i]==0,"reboot reserved fields are zero");
        for(int seconds:new int[]{0,1,43200,45296,86399}) {
            byte[] sync=Protocol.clockSync(seconds);
            check(Protocol.valid(sync)&&sync[0]==0x72&&sync[1]==(byte)0xf5&&sync[2]==1,"clock sync checksum/version");
            check(((sync[3]&255)|((sync[4]&255)<<8)|((sync[5]&255)<<16)|((sync[6]&255)<<24))==seconds,"local seconds wire order");
            for(int i=7;i<15;i++)check(sync[i]==0,"reserved clock fields are zero");
        }
        for(int seconds:new int[]{-1,86400,Integer.MAX_VALUE}) {
            try {Protocol.clockSync(seconds);throw new AssertionError("accepted invalid local time");}catch(IllegalArgumentException expected){}
        }
        check(Protocol.text("88",1)[1]==(byte)0x81 && Protocol.text("88",2)[1]==(byte)0x82, "stock indicator selectors");
        check(Protocol.valid(Protocol.text("88",0)), "indicator checksum");
        byte[] lightsOnly=Protocol.text("     ",2);
        check(lightsOnly[1]==(byte)0x82 && Protocol.valid(lightsOnly),"LED-only selector/checksum");
        for(int i=4;i<9;i++)check(Protocol.glyph((char)lightsOnly[i])==0,"LED-only blank glyphs");
        try { Protocol.text("88",3); throw new AssertionError("accepted invalid selector"); } catch(IllegalArgumentException expected) {}
        for(int mode=0;mode<=7;mode++)for(int speed=0;speed<=1;speed++){
            byte[] packet=Protocol.internalLed(mode,speed);
            check(Protocol.valid(packet)&&packet[0]==0x72&&packet[1]==(byte)0x84&&packet[2]==mode&&packet[3]==speed,"internal LED mode/tempo frame");
            for(int i=4;i<15;i++)check(packet[i]==0,"internal LED reserved bytes are zero");
        }
        for(int[] invalid:new int[][]{{-1,0},{8,0},{0,-1},{0,2}}){
            try { Protocol.internalLed(invalid[0],invalid[1]); throw new AssertionError("accepted invalid internal LED request"); }
            catch(IllegalArgumentException expected) {}
        }
        check(Protocol.textFirmware("RT11CR_1.01.09_260424") && Protocol.controlsFirmware("RT11CR_1.01.09_260424"),"exclusive button firmware");
        for(int mode=0;mode<=3;mode++) {
            byte[] packet=Protocol.buttonMode(mode);
            check(Protocol.valid(packet) && packet[0]==0x72 && packet[1]==(byte)0xf0 && packet[2]==4 && packet[3]==mode,"release/custom/lock mode frame");
        }
        for(int mode:new int[]{-1,4,255}) {
            try { Protocol.buttonMode(mode); throw new AssertionError("accepted invalid button mode"); }
            catch(IllegalArgumentException expected) {}
        }
        byte[] flipOn=Protocol.displayFlip(true), flipOff=Protocol.displayFlip(false);
        check(Protocol.valid(flipOn) && flipOn[0]==0x72 && flipOn[1]==(byte)0xf0 && flipOn[2]==5 && flipOn[3]==1,"FW50 flip-on frame");
        check(Protocol.valid(flipOff) && flipOff[2]==5 && flipOff[3]==0,"FW50 flip-off frame");
        check(Protocol.accessoryFirmware(Protocol.ACCESSORY_FIRMWARE_50) && Protocol.supportsReboot(Protocol.ACCESSORY_FIRMWARE_50),"FW50 recognized");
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
        for(int role=0;role<3;role++)for(int level=0;level<10;level++)check(Protocol.encryptedHidOwner(role,level)==(role==1 && (level==4 || level==5 || level==7 || level==8)),"confirmed owner role and completed encrypted link levels only");
        String call=Protocol.alertLabel(2,"Phone");
        String protect=Protocol.alertLabel(2,"Protect+");
        String green=Protocol.alertLabel(1,"Télegram");
        check(call.equals("PHONE") && protect.equals("PROTECT+"),"red labels use originating app names");
        check(green.equals("TELEGRAM"),"green label is normalized app name");
        check(Protocol.alertLabel(0,"Ignored").isEmpty(),"ignored notifications have no shortcut label");
        check(Protocol.notificationShortcut(call,green,"").equals("PHONE"),"red wins over pending green with forwarding off");
        check(Protocol.notificationShortcut(protect,green,"OLD APP").equals("PROTECT+"),"Protect beats old forwarded text");
        check(Protocol.notificationShortcut("",green,"OLD APP").equals("TELEGRAM"),"removing red reveals green app name");
        check(Protocol.notificationShortcut("","","LAST APP").equals("LAST APP"),"no pending alerts preserves last-forwarded fallback");
        check(Protocol.notificationShortcut("","","").equals("NO ALERT"),"removed alerts and no forwarded history clear shortcut");
        System.out.println("Protocol checks passed: captured packet, checksums, marquee, glyphs and bounds.");
    }
    static void check(boolean value,String name) { if(!value)throw new AssertionError(name); }
}
