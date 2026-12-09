import com.bako.ringlab.HidScript;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.Arrays;

public final class HidScriptTest {
    private static void check(boolean value) { if (!value) throw new AssertionError(); }
    private static void reject(String name, int target, String source) {
        try { HidScript.compile(name,target,source); throw new AssertionError("Accepted invalid input"); }
        catch (IllegalArgumentException expected) { }
    }
    public static void main(String[] args) throws Exception {
        HidScript.Compiled demo=HidScript.compile("ORBIT_KEYS",HidScript.LINUX,"STRING Aa!\nCTRL L\nDELAY 500\nENTER");
        byte[] bytes=demo.bytes();
        byte[] expected={1,2,4, 1,0,4, 1,2,30, 1,1,15, 2,(byte)244,1, 1,0,40};
        check(Arrays.equals(Arrays.copyOfRange(bytes,40,bytes.length),expected));
        check(demo.durationMs==900 && demo.keyCount==5 && demo.programBytes==18);
        check(bytes[5]==2 && bytes[6]==1 && bytes[7]==10 && bytes[18]==0 && bytes[31]==0);
        bytes[0]=0;check(demo.bytes()[0]=='O');
        for(int target=1;target<=3;target++)check(HidScript.compile("TEST",target,HidScript.DEFAULT_SOURCE).bytes()[5]==target);
        StringBuilder ascii=new StringBuilder("STRING ");
        for(char c=32;c<127;c++)ascii.append(c);
        check(HidScript.compile("TEST",1,ascii.toString()).keyCount==95);
        check(Arrays.equals(HidScript.compile("TEST",1,"STRING x \r\nENTER\r\n").bytes(),HidScript.compile("TEST",1,"STRING x \nENTER\n").bytes()));
        reject("",1,"ENTER");reject(" spaced ",1,"ENTER");reject("123456789012345678901234",1,"ENTER");reject("R11C_1304",1,"ENTER");reject("r11c_abcd",1,"ENTER");
        check(HidScript.compile("MY_KEYS",1,"ENTER").bytes()[7]==7);
        reject("BAD\nNAME",1,"ENTER");reject("TEST",0,"ENTER");reject("TEST",5,"ENTER");
        check(HidScript.compile("TEST",HidScript.APPLE,"ENTER").bytes()[5]==HidScript.ANDROID);
        reject("TEST",1,"REM nothing");reject("TEST",1,"DELAY 1");reject("TEST",1,"STRING café");
        reject("TEST",1,"STRING \t");reject("TEST",1,"DELAY -1\nENTER");reject("TEST",1,"DELAY 10001\nENTER");
        reject("TEST",1,"DELAY 999999999999999999\nENTER");reject("TEST",1,"CTRL CTRL L");
        reject("TEST",1,"REPEAT 99");reject("TEST",1,"DEFAULT_DELAY 1");reject("TEST",1,"GUI");
        StringBuilder full=new StringBuilder("STRING ");for(int i=0;i<512;i++)full.append('a');
        check(HidScript.compile("TEST",1,full.toString()).programBytes==1536);reject("TEST",1,full+"a");
        check(HidScript.compile("TEST",1,full.substring(0,7+500)).programBytes==1500);
        check(HidScript.compile("TEST",1,full.substring(0,7+255)).programBytes==765);
        reject("TEST",1,"DELAY 10000\nDELAY 10000\nDELAY 10000\nDELAY 10000\nDELAY 10000\nDELAY 10000\nENTER");
        String url=HidScript.openUrl("https://example.com/",HidScript.ANDROID);
        check(url.contains("DELAY 1500\nGUI B\nDELAY 1200\nCTRL L"));
        check(HidScript.compile("ORBIT_KEYS",HidScript.ANDROID,url).keyCount==23);
        check(!HidScript.openUrl("https://example.com/",HidScript.WINDOWS).contains("GUI B"));
        String win=HidScript.openUrl("https://example.com/",HidScript.WINDOWS);
        check(win.contains("GUI R\nDELAY 800\nSTRING https://example.com/"));
        check(!win.contains("CTRL L"));
        for(String bad:new String[]{"javascript:alert(1)","https://example.com/\nENTER","https://user@example.com/","file:///tmp/test","https://"}) {
            try {HidScript.openUrl(bad,HidScript.ANDROID);throw new AssertionError("Accepted URL");}catch(IllegalArgumentException rejected) { }
        }
        if(args.length==1) {
            java.nio.file.Path output=Paths.get(args[0]);
            Files.write(output,demo.bytes());
            Files.write(output.resolveSibling("500-chars.ohid"),HidScript.compile("ORBIT_KEYS",2,full.substring(0,7+500)).bytes());
            Files.write(output.resolveSibling("max-profile.ohid"),HidScript.compile("ORBIT_KEYS",3,full.toString()).bytes());
        }
        System.out.println("HID compiler: golden key reports, all printable US ASCII, profiles, limits, malformed input and URL template PASS");
    }
}
