package com.bako.ringlab;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;
import java.util.Locale;

/** Parses an OTA package without granting permission to install it. */
public final class FirmwareImage {
    private final byte[] bytes;
    public final String hardware, version, sha256;
    public final boolean applicationCrcPresent;

    static final class Release {
        final String sha256, hardware, sourceVersion, targetVersion;
        final String destinationAddress;
        final int fragmentBytes;
        final boolean dataWithoutResponse, externalBenchPower;
        final String assetPath;
        private Release(String destinationAddress,String sha256,String hardware,String sourceVersion,String targetVersion,
                        int fragmentBytes,boolean dataWithoutResponse) {
            this.destinationAddress=destinationAddress;
            this.sha256=sha256;this.hardware=hardware;this.sourceVersion=sourceVersion;
            this.targetVersion=targetVersion;this.fragmentBytes=fragmentBytes;this.dataWithoutResponse=dataWithoutResponse;
            this.externalBenchPower="26ee0ba474b6d0c35f54af5b0ff8f85c6c27626eb7eddaa66afbfc1ddd7c84e9".equals(sha256)&&
                    "RT11C_V1.0".equals(hardware)&&"RT11C_1.04.11_261130".equals(sourceVersion)&&"RT11C_1.04.12_261130".equals(targetVersion)&&fragmentBytes==20&&!dataWithoutResponse;
            this.assetPath=Protocol.STOCK_FIRMWARE.equals(targetVersion)?"firmware/reference/REFERENCE_ONLY_"+Protocol.STOCK_FIRMWARE+".bin":
                    "firmware/trial/EXPERIMENTAL_FIRST_BOOT_"+targetVersion+".bin";
        }
        boolean matchesAddress(String address) { return destinationAddress==null||destinationAddress.equals(address); }
    }
    private static final String FW46_SHA="f46fa1b09e9497b14da90d8f8d9707a43ac75e54c1690e1ce3c5092966624ac4";
    private static final String FW47_SHA="746248cb05b57aa5518d7572f61835d614834c393072e2985bcf20e2463a0b71";
    private static final String FW48_SHA="a05e1c877f267d561ec5e818367c04d5d12f25041cbaa64a21e0716b0bc87ed2";
    private static final String FW49_SHA="ab9a01d57e8338e92a62f8882171590e9e42ea1f5286494390f6de83c8feddf0";
    private static final String FW50_SHA="c1bdc60fab958fc6167592691db911583b5763c8f5fb0d4cba467779e2b3b0f7";
    // FW51 = FW50 + the stock control-write gate that rejected 0xf0/5 before the runtime flip branch (flip-write status=10 root cause).
    private static final String FW51_SHA="9700db9ca08e04e4788c31d655b10ae84841eae0751b3bbe723f1d502a322e5a";
    // FW47 = FW46 + one-shot HID exit (ring releases itself after each run; never waits for the victim).
    // FW46 stays bundled as the rollback target. FW45 bundle retired.
    private static final Release[] RELEASES = {
        new Release(null,FW46_SHA,Protocol.HARDWARE,"RT11C_1.00.12_250610",Protocol.ACCESSORY_FIRMWARE_46,244,false),
        new Release(null,FW47_SHA,Protocol.HARDWARE,Protocol.STOCK_FIRMWARE,Protocol.ACCESSORY_FIRMWARE_47,244,false),
        new Release(null,FW46_SHA,Protocol.HARDWARE,Protocol.ACCESSORY_FIRMWARE_25,Protocol.ACCESSORY_FIRMWARE_46,244,false),
        new Release(null,FW46_SHA,Protocol.HARDWARE,"RT11C_1.04.27_261130",Protocol.ACCESSORY_FIRMWARE_46,244,false),
        new Release(null,FW46_SHA,Protocol.HARDWARE,Protocol.ACCESSORY_FIRMWARE_28,Protocol.ACCESSORY_FIRMWARE_46,244,false),
        new Release(null,FW46_SHA,Protocol.HARDWARE,Protocol.ACCESSORY_FIRMWARE,Protocol.ACCESSORY_FIRMWARE_46,244,false),
        new Release(null,FW46_SHA,Protocol.HARDWARE,Protocol.ACCESSORY_FIRMWARE_30,Protocol.ACCESSORY_FIRMWARE_46,244,false),
        new Release(null,FW46_SHA,Protocol.HARDWARE,Protocol.ACCESSORY_FIRMWARE_31,Protocol.ACCESSORY_FIRMWARE_46,244,false),
        new Release(null,FW46_SHA,Protocol.HARDWARE,Protocol.ACCESSORY_FIRMWARE_41,Protocol.ACCESSORY_FIRMWARE_46,244,false),
        new Release(null,FW46_SHA,Protocol.HARDWARE,Protocol.ACCESSORY_FIRMWARE_42,Protocol.ACCESSORY_FIRMWARE_46,244,false),
        new Release(null,FW46_SHA,Protocol.HARDWARE,Protocol.ACCESSORY_FIRMWARE_44,Protocol.ACCESSORY_FIRMWARE_46,244,false),
        new Release(null,FW46_SHA,Protocol.HARDWARE,Protocol.ACCESSORY_FIRMWARE_45,Protocol.ACCESSORY_FIRMWARE_46,244,false),
        new Release(null,FW47_SHA,Protocol.HARDWARE,Protocol.ACCESSORY_FIRMWARE_46,Protocol.ACCESSORY_FIRMWARE_47,244,false),
        new Release(null,FW48_SHA,Protocol.HARDWARE,Protocol.ACCESSORY_FIRMWARE_47,Protocol.ACCESSORY_FIRMWARE_48,244,false),
        new Release(null,FW49_SHA,Protocol.HARDWARE,Protocol.ACCESSORY_FIRMWARE_48,Protocol.ACCESSORY_FIRMWARE_49,244,false),
        new Release(null,FW50_SHA,Protocol.HARDWARE,Protocol.ACCESSORY_FIRMWARE_49,Protocol.ACCESSORY_FIRMWARE_50,244,false),
        // FW50→FW49 rollback replaced by FW50→FW51 upgrade + FW51→FW50 rollback: one route per source (reviewedReleaseFor ambiguity guard).
        new Release(null,FW51_SHA,Protocol.HARDWARE,Protocol.ACCESSORY_FIRMWARE_50,Protocol.ACCESSORY_FIRMWARE_51,244,false),
        new Release(null,FW50_SHA,Protocol.HARDWARE,Protocol.ACCESSORY_FIRMWARE_51,Protocol.ACCESSORY_FIRMWARE_50,244,false)
    };
    // User-selected R11C route; every transfer remains bound to the exact scanned address and live source identity.
    static Release experimentalFor(String address,String hardware,String sourceVersion) {
        return experimentalFor(address,hardware,sourceVersion,null);
    }
    static Release experimentalFor(String address,String hardware,String sourceVersion,String targetVersion) {
        if(address==null||!address.matches("[0-9A-F]{2}(:[0-9A-F]{2}){5}")||!Protocol.HARDWARE.equals(hardware))return null;
        if(targetVersion==null)targetVersion=Protocol.STOCK_FIRMWARE;
        boolean upgradeSource=Protocol.stockFirmware(sourceVersion)||
                sourceVersion!=null&&sourceVersion.matches("RT11C_1\\.04\\.(2[5-9]|3[01]|4[1-8])_\\d{6}");
        if(upgradeSource&&!Protocol.STOCK_FIRMWARE.equals(sourceVersion)&&Protocol.STOCK_FIRMWARE.equals(targetVersion))
            return new Release(address,"2d0f480efde36a17bdd1896020fff2a4f2b3105da72077b1d0b9664a29aaf1c2",
                    Protocol.HARDWARE,sourceVersion,Protocol.STOCK_FIRMWARE,244,false);
        return null;
    }
    Release experimentalReleaseFor(String address,String hardware,String sourceVersion) {
        Release trial=experimentalFor(address,hardware,sourceVersion,version);
        return trial!=null&&trial.hardware.equals(this.hardware)&&trial.targetVersion.equals(version)&&trial.sha256.equals(sha256)?trial:null;
    }
    public boolean isExperimentalFor(String address,String hardware,String sourceVersion) {
        return experimentalReleaseFor(address,hardware,sourceVersion)!=null;
    }

    public boolean isExternalPowerBenchFor(String address,String hardware,String sourceVersion) {
        Release trial=experimentalReleaseFor(address,hardware,sourceVersion);
        return trial!=null&&trial.externalBenchPower;
    }

    private FirmwareImage(byte[] bytes,String hardware,String version,String sha256) {
        this.bytes=bytes;this.hardware=hardware;this.version=version;this.sha256=sha256;
        applicationCrcPresent=u16(bytes,0x56)!=0;
    }
    public static boolean recognizedHardware(String value) {
        return "RT11C_V1.0".equals(value)||"RT11CR_V1.0".equals(value);
    }
    public static FirmwareImage parse(byte[] input) {
        if(input==null||input.length<0x2800||input.length>0x24050||(input.length&3)!=0)
            throw new IllegalArgumentException("Unexpected firmware package size/alignment");
        byte[] b=input.clone();
        if(u32(b,0)!=0x81bdc3e5L)throw new IllegalArgumentException("Not a QRing OTA package");
        if(u32(b,4)!=b.length-80||u32(b,8)!=b.length-80||u32(b,12)!=sum(b,80,b.length))
            throw new IllegalArgumentException("Firmware wrapper length/checksum mismatch");
        String version=ascii(b,0x10,0x30),hardware=ascii(b,0x30,0x50);
        String prefix="RT11C_V1.0".equals(hardware)?"RT11C_":"RT11CR_";
        if(!recognizedHardware(hardware)||!version.matches(prefix+"[0-9]\\.[0-9]{2}\\.[0-9]{2}_[0-9]{6}"))
            throw new IllegalArgumentException("Unsupported or mixed firmware hardware/version");
        int control=u16(b,0x52),crc=u16(b,0x56);
        if((control!=0x0901&&control!=0x0981)||u32(b,0x58)!=b.length-0x450||
                u32(b,0x6c)!=0x826400||u32(b,0x78)!=0x826000)
            throw new IllegalArgumentException("Unexpected application bounds/header");
        if(crc!=0&&crc!=applicationCrc(b))
            throw new IllegalArgumentException("Application CRC mismatch");
        try {
            if(crc==0&&!Arrays.equals(Arrays.copyOfRange(b,452,484),applicationSha256(b)))
                throw new IllegalArgumentException("Application SHA-256 mismatch");
            StringBuilder digest=new StringBuilder();
            for(byte value:MessageDigest.getInstance("SHA-256").digest(b))
                digest.append(String.format(Locale.ROOT,"%02x",value&255));
            return new FirmwareImage(b,hardware,version,digest.toString());
        } catch(NoSuchAlgorithmException impossible) { throw new IllegalStateException(impossible); }
    }
    // IC12 normal image: vendor prepend_header oracle, excluding the auth-header area.
    static int applicationCrc(byte[] b){return crc(b,1088,b.length,crc(b,92,832,0));}
    private static byte[] applicationSha256(byte[] b)throws NoSuchAlgorithmException {
        MessageDigest digest=MessageDigest.getInstance("SHA-256");
        digest.update(b,92,360);digest.update(b,484,348);digest.update(b,1088,b.length-1088);return digest.digest();
    }
    public int length(){return bytes.length;}
    public byte[] bytes(){return bytes.clone();}
    public String blockReason(String deviceHardware,String sourceVersion) {
        if(!recognizedHardware(deviceHardware))return "Ring hardware is not supported";
        if(!hardware.equals(deviceHardware))return "Firmware targets different ring hardware";
        if("RT11CR_V1.0".equals(deviceHardware))return "Old RT11CR hardware is offline-test-only; Android installation is disabled";
        if(retired(version)||retired(sourceVersion))return "Retired firmware is blocked; a reviewed recovery route is required";
        if(releaseFor(deviceHardware,sourceVersion)==null)return "No reviewed PWNRing release for this hardware and installed firmware";
        return "";
    }
    public boolean isApprovedFor(String deviceHardware,String sourceVersion) {
        return blockReason(deviceHardware,sourceVersion).isEmpty();
    }
    public String blockReason(String deviceAddress,String deviceHardware,String sourceVersion) {
        String reason=blockReason(deviceHardware,sourceVersion);
        if(!reason.isEmpty())return reason;
        return deviceAddress!=null&&deviceAddress.matches("[0-9A-F]{2}(:[0-9A-F]{2}){5}")&&
                releaseFor(deviceHardware,sourceVersion).matchesAddress(deviceAddress)?"":"Select and verify this ring again";
    }
    public boolean isApprovedFor(String deviceAddress,String deviceHardware,String sourceVersion) {
        return blockReason(deviceAddress,deviceHardware,sourceVersion).isEmpty();
    }
    static Release reviewedReleaseFor(String deviceHardware,String sourceVersion) {
        if(!"RT11C_V1.0".equals(deviceHardware)||retired(sourceVersion))return null;
        Release selected=null;
        for(Release r:RELEASES)
            if(r.hardware.equals(deviceHardware)&&r.sourceVersion.equals(sourceVersion)&&
                    !retired(r.targetVersion)&&r.targetVersion.matches("RT11C_[0-9]\\.[0-9]{2}\\.[0-9]{2}_[0-9]{6}")&&
                    r.sha256.matches("[0-9a-f]{64}")&&r.fragmentBytes>=20&&r.fragmentBytes<=244) {
                if(selected!=null)return null;
                selected=r;
            }
        return selected;
    }
    static boolean hasCandidateTo(String deviceHardware,String sourceVersion,String targetVersion){
        Release r=reviewedReleaseFor(deviceHardware,sourceVersion);
        return r!=null&&targetVersion.equals(r.targetVersion);
    }
    Release releaseFor(String deviceHardware,String sourceVersion) {
        Release r=reviewedReleaseFor(deviceHardware,sourceVersion);
        return r!=null&&r.hardware.equals(hardware)&&r.targetVersion.equals(version)&&r.sha256.equals(sha256)?r:null;
    }
    private static boolean retired(String value) {
        return value!=null&&(value.contains("_1.02.01_")||value.contains("_1.03.07_"));
    }
    private static String ascii(byte[] b,int start,int end) {
        int stop=start;while(stop<end&&b[stop]!=0){if(b[stop]<0x20||b[stop]>0x7e)throw new IllegalArgumentException("Non-ASCII firmware identity");stop++;}
        if(stop==start||stop==end)throw new IllegalArgumentException("Unterminated firmware identity");
        for(int i=stop;i<end;i++)if(b[i]!=0)throw new IllegalArgumentException("Nonzero firmware identity padding");
        return new String(Arrays.copyOfRange(b,start,stop),StandardCharsets.US_ASCII);
    }
    static int u16(byte[] b,int at){return (b[at]&255)|((b[at+1]&255)<<8);}
    static long u32(byte[] b,int at){return (u16(b,at)&65535L)|((long)u16(b,at+2)<<16);}
    static long sum(byte[] b,int start,int end){long value=0;for(int i=start;i<end;i++)value=(value+(b[i]&255))&0xffffffffL;return value;}
    static int crc(byte[] b,int start,int end,int value) {
        for(int i=start;i<end;i++){value^=b[i]&255;for(int bit=0;bit<8;bit++)value=(value>>>1)^((value&1)!=0?0xa001:0);}
        return value;
    }
}
