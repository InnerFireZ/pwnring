import com.bako.ringlab.FirmwareImage;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.Arrays;

public final class FirmwareImageTest {
    static final String HW="RT11C_V1.0",SOURCE="RT11C_1.00.12_250610",TARGET="RT11C_1.04.01_251215";
    static void check(boolean value){if(!value)throw new AssertionError();}
    static void put16(byte[] b,int at,int value){b[at]=(byte)value;b[at+1]=(byte)(value>>>8);}
    static void put32(byte[] b,int at,long value){put16(b,at,(int)value);put16(b,at+2,(int)(value>>>16));}
    static long u32(byte[] b,int at){return (b[at]&255L)|((b[at+1]&255L)<<8)|((b[at+2]&255L)<<16)|((b[at+3]&255L)<<24);}
    static int crc(byte[] bytes,int start,int initial){
        int crc=initial;for(int i=start;i<bytes.length;i++){crc^=bytes[i]&255;for(int bit=0;bit<8;bit++)crc=(crc&1)!=0?(crc>>>1)^0xa001:crc>>>1;}return crc;
    }
    static void identity(byte[] b,int start,String value){Arrays.fill(b,start,start+32,(byte)0);byte[] text=value.getBytes(StandardCharsets.US_ASCII);System.arraycopy(text,0,b,start,text.length);}
    static void outerChecksum(byte[] b){long sum=0;for(int i=80;i<b.length;i++)sum+=b[i]&255;put32(b,12,sum);}
    static void seal(byte[] b){
        put16(b,0x56,0);
        try {java.security.MessageDigest d=java.security.MessageDigest.getInstance("SHA-256");d.update(b,92,360);d.update(b,484,348);d.update(b,1088,b.length-1088);System.arraycopy(d.digest(),0,b,452,32);}
        catch(java.security.NoSuchAlgorithmException impossible){throw new AssertionError(impossible);}
        outerChecksum(b);
    }
    static int applicationCrc(byte[] b){int v=0;for(int[] range:new int[][]{{92,832},{1088,b.length}})for(int i=range[0];i<range[1];i++){v^=b[i]&255;for(int bit=0;bit<8;bit++)v=(v>>>1)^((v&1)!=0?0xa001:0);}return v;}
    static byte[] fixture(String hardware,String version){
        byte[] b=new byte[0x2800];for(int i=0x450;i<b.length;i++)b[i]=(byte)(i*17+31);
        put32(b,0,0x81bdc3e5L);put32(b,4,b.length-80);put32(b,8,b.length-80);identity(b,16,version);identity(b,48,hardware);
        put16(b,0x52,0x0901);put32(b,0x58,b.length-0x450);put32(b,0x6c,0x826400);put32(b,0x78,0x826000);seal(b);return b;
    }
    static void rejected(byte[] b){try{FirmwareImage.parse(b);throw new AssertionError("Invalid image accepted");}catch(IllegalArgumentException expected){}}
    public static void main(String[] args)throws Exception {
        byte[] original=fixture(HW,TARGET);FirmwareImage image=FirmwareImage.parse(original);
        check(image.hardware.equals(HW)&&image.version.equals(TARGET)&&image.length()==original.length&&!image.applicationCrcPresent);
        check(!image.isApprovedFor(HW,SOURCE)&&image.blockReason(HW,SOURCE).contains("No reviewed"));
        check(image.blockReason("RT11CR_V1.0",SOURCE).contains("different"));
        check(FirmwareImage.recognizedHardware(HW)&&FirmwareImage.recognizedHardware("RT11CR_V1.0")&&!FirmwareImage.recognizedHardware(null));
        FirmwareImage old=FirmwareImage.parse(fixture("RT11CR_V1.0","RT11CR_1.04.01_260424"));
        check(old.blockReason("RT11CR_V1.0","RT11CR_1.00.09_260424").contains("offline-test-only")&&!old.isApprovedFor("RT11CR_V1.0","RT11CR_1.00.09_260424"));
        for(String version:new String[]{"RT11C_1.02.01_260424","RT11C_1.03.07_260424"})
            check(FirmwareImage.parse(fixture(HW,version)).blockReason(HW,SOURCE).contains("Retired"));
        check(image.blockReason(HW,"RT11C_1.02.01_260424").contains("Retired"));
        byte[] copy=image.bytes();copy[0]=0;original[0]=0;check(image.bytes()[0]==(byte)0xe5);
        rejected(null);rejected(new byte[0]);rejected(new byte[0x2801]);rejected(new byte[0x24054]);
        byte[] valid=fixture(HW,TARGET);
        for(int position:new int[]{0,4,8,12,0x450}){byte[] b=valid.clone();b[position]^=1;rejected(b);}
        for(int position:new int[]{0x52,0x58,0x6c,0x78}){byte[] b=valid.clone();b[position]^=1;outerChecksum(b);rejected(b);}
        byte[] b=fixture("RT11CR_V1.0",TARGET);rejected(b);
        b=valid.clone();b[47]=1;rejected(b);
        b=valid.clone();b[16]=(byte)0xff;rejected(b);
        b=valid.clone();Arrays.fill(b,16,48,(byte)'X');rejected(b);
        b=valid.clone();Arrays.fill(b,452,484,(byte)0xff);put16(b,0x56,applicationCrc(b));outerChecksum(b);check(FirmwareImage.parse(b).applicationCrcPresent);
        b[0x450]^=1;outerChecksum(b);rejected(b);
        for(int at:new int[]{92,451,452,483,484,831,1088,valid.length-1}){b=valid.clone();b[at]^=1;outerChecksum(b);rejected(b);}
        if(args.length==1){
            Path root=Paths.get(args[0]);
            String[][] packages={{"R11C_1304/RT11C_1.00.12_250610.bin","cb9cc77ff9db034d36f302bb6b85617d36970455e6e7a7b3200917d4520e968a"},
                {"R11C_1304/RT11C_1.00.17_251215.bin","2d0f480efde36a17bdd1896020fff2a4f2b3105da72077b1d0b9664a29aaf1c2"},
                {"RT11CR_1.00.09_260424.bin","3f27c47d5ab829ad768e4f4dcfb2aa5153f36dcbb1e3defd721520920ce5a3fb"}};
            for(String[] entry:packages){FirmwareImage stock=FirmwareImage.parse(Files.readAllBytes(root.resolve(entry[0])));check(stock.sha256.equals(entry[1])&&!stock.applicationCrcPresent&&!stock.isApprovedFor(stock.hardware,SOURCE));}
        }
        System.out.println("FirmwareImage PASS: wrapper/hardware/version/bounds/CRC checks, immutable bytes and retired-image rejection");
    }
}
