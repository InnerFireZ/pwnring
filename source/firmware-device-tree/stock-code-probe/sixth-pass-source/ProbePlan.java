package com.bako.pwnringstockprobe;
import com.bako.ringlab.Protocol;
import java.util.Arrays;
import java.util.HashMap;
final class ProbePlan {
 static final String FIRMWARE="RT11C_1.00.12_250610";
 private static final int[][] SPECS={{0x826400,256},{0x4b00,256},{0x2016ac,4},{0x81bd00,256},{0x81c100,256},{0x81c000,256}};
 private static final String ANCHOR="0048004765668200c046c04600f016f810b5642902d116f037fc10bd782902d116f068fc10bd732902d117f0d9fd10bd002010bd1fb516f03bfd1fbd03488546fff7f8ff00f0a0fa1af4b6f20038200010b5b14ab149b24819f4f6f1b14ab249b24819f4f1f1b249b24819f453f210bd10b5b14ab149b24819f4e6f1b14ab249b24819f4e1f1b249b24819f443f210bd70b50546def786df0446af49e2f7f1da002817d0e800ad49001940184069002810d02846e2f715db04462946e2f7e1da002807d0a088a84203d1a3480b30854201d3002070bde0690121084370bda049002809d0012809d0022809d0032802d17d20c000486070476420fbe7c820f9e7";
 private static final HashMap<Integer,byte[]> seen=new HashMap<>();
 private static boolean dispatcherLiteral,allocatorLiteral;
 static int word(byte[] p,int offset){return (p[offset]&255)|((p[offset+1]&255)<<8)|((p[offset+2]&255)<<16)|((p[offset+3]&255)<<24);}
 static int address(byte[] p){return (p[1]&255)<<24|(p[2]&255)<<16|(p[3]&255)<<8|(p[4]&255);}
 static int length(byte[] p){return (p[5]&255)<<24|(p[6]&255)<<16|(p[7]&255)<<8|(p[8]&255);}
 static byte[] request(int address,int length){return Protocol.frame(0xc0,address>>>24,(address>>>16)&255,(address>>>8)&255,address&255,length>>>24,(length>>>16)&255,(length>>>8)&255,length&255);}
 static byte[][] reads(){byte[][] packets=new byte[SPECS.length*2][];for(int i=0;i<SPECS.length;i++){packets[i*2]=request(SPECS[i][0],SPECS[i][1]);packets[i*2+1]=request(SPECS[i][0],SPECS[i][1]);}return packets;}
 static boolean safeRead(byte[] value){for(int[] spec:SPECS)if(Arrays.equals(value,request(spec[0],spec[1])))return true;return false;}
 static boolean maySend(byte[] value){if(!safeRead(value))return false;int a=address(value);return a==0x2016ac?dispatcherLiteral:((a==0x81bd00||a==0x81c100||a==0x81c000))?seen.containsKey(0x2016ac):true;}
 static void reset(){seen.clear();dispatcherLiteral=allocatorLiteral=false;}
 static boolean accept(byte[] request,byte[] value){
  if(!safeRead(request)||value==null||value.length!=length(request))return false;
  int a=address(request);
  if(a==0x826400){StringBuilder hex=new StringBuilder();for(byte b:value)hex.append(String.format(java.util.Locale.ROOT,"%02x",b&255));if(!ANCHOR.equals(hex.toString()))return false;}
  if(a==0x4b00){if(word(value,12)!=0x2016ac)return false;dispatcherLiteral=true;}
  if(a==0x12d30){if(word(value,0x8c)!=0x201614)return false;allocatorLiteral=true;}
  if(a==0x2016ac&&(!dispatcherLiteral||word(value,0)!=0x81b8a9))return false;
  byte[] prior=seen.get(a);if(prior!=null)return Arrays.equals(prior,value);seen.put(a,value.clone());return true;
 }
 public static void main(String[] args){
  for(byte[] packet:reads()){
   if(!Protocol.valid(packet)||!safeRead(packet))throw new AssertionError();
   for(int i=0;i<packet.length;i++){byte[] changed=packet.clone();changed[i]^=1;if(safeRead(changed))throw new AssertionError("Expanded read range");}
  }
  reset();if(maySend(request(0x2016ac,4))||maySend(request(0x201614,4)))throw new AssertionError("Unverified pointer literal");
  byte[] literal=new byte[256];literal[12]=(byte)0xac;literal[13]=0x16;literal[14]=0x20;
  if(!accept(request(0x4b00,256),literal)||!maySend(request(0x2016ac,4)))throw new AssertionError("Dispatcher guard");
  if(maySend(request(0x81bd00,256)))throw new AssertionError("Unverified target");
  byte[] target={(byte)0xa9,(byte)0xb8,(byte)0x81,0};if(!accept(request(0x2016ac,4),target)||!maySend(request(0x81bd00,256)))throw new AssertionError("Target guard");
  target[0]^=2;if(accept(request(0x2016ac,4),target))throw new AssertionError("Changed target");
  literal[13]^=1;if(accept(request(0x4b00,256),literal))throw new AssertionError("Changed dispatcher literal");
  if(safeRead(Protocol.text("HELLO"))||safeRead(request(0x200000,4))||safeRead(request(0x2016ac,8)))throw new AssertionError("Non-allowlisted memory");
  byte[] anchor=new byte[256];for(int i=0;i<256;i++)anchor[i]=(byte)Integer.parseInt(ANCHOR.substring(i*2,i*2+2),16);
  if(!accept(request(0x826400,256),anchor)||!accept(request(0x826400,256),anchor))throw new AssertionError("Stock anchor");anchor[7]^=1;if(accept(request(0x826400,256),anchor))throw new AssertionError("Changed stock anchor");
  System.out.println("Fixed stock/ROM ranges and two literal-guarded4-byte API pointers; mutation checks PASS");
 }
}
