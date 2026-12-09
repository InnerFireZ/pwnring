package com.bako.pwnringstockprobe;
import com.bako.ringlab.Protocol;
import java.util.Arrays;
import java.util.HashMap;
final class ProbePlan {
 static final String FIRMWARE="RT11C_1.00.12_250610";
 static final int LENGTH=256;
 private static final int[] ADDRESSES={0x826400,0x4900,0x12c30};
 private static final String ANCHOR="0048004765668200c046c04600f016f810b5642902d116f037fc10bd782902d116f068fc10bd732902d117f0d9fd10bd002010bd1fb516f03bfd1fbd03488546fff7f8ff00f0a0fa1af4b6f20038200010b5b14ab149b24819f4f6f1b14ab249b24819f4f1f1b249b24819f453f210bd10b5b14ab149b24819f4e6f1b14ab249b24819f4e1f1b249b24819f443f210bd70b50546def786df0446af49e2f7f1da002817d0e800ad49001940184069002810d02846e2f715db04462946e2f7e1da002807d0a088a84203d1a3480b30854201d3002070bde0690121084370bda049002809d0012809d0022809d0032802d17d20c000486070476420fbe7c820f9e7";
 private static final HashMap<Integer,byte[]> seen=new HashMap<>();
 static byte[] request(int address){return Protocol.frame(0xc0,address>>>24,(address>>>16)&255,(address>>>8)&255,address&255,0,0,1,0);}
 static byte[][] reads(){byte[][] packets=new byte[6][];for(int i=0;i<3;i++){packets[i*2]=request(ADDRESSES[i]);packets[i*2+1]=request(ADDRESSES[i]);}return packets;}
 static boolean safeRead(byte[] value){for(int address:ADDRESSES)if(Arrays.equals(value,request(address)))return true;return false;}
 static void reset(){seen.clear();}
 static boolean accept(byte[] request,byte[] value){
  if(!safeRead(request)||value==null||value.length!=LENGTH)return false;
  int address=(request[1]&255)<<24|(request[2]&255)<<16|(request[3]&255)<<8|(request[4]&255);
  if(address==ADDRESSES[0]){StringBuilder hex=new StringBuilder();for(byte b:value)hex.append(String.format(java.util.Locale.ROOT,"%02x",b&255));if(!ANCHOR.equals(hex.toString()))return false;}
  byte[] prior=seen.get(address);if(prior!=null)return Arrays.equals(prior,value);seen.put(address,value.clone());return true;
 }
 public static void main(String[] args){
  for(byte[] packet:reads()){
   if(!Protocol.valid(packet)||!safeRead(packet))throw new AssertionError("Invalid fixed read");
   for(int i=0;i<packet.length;i++){byte[] changed=packet.clone();changed[i]^=1;if(safeRead(changed))throw new AssertionError("Expanded allowlist");}
  }
  if(safeRead(Protocol.text("HELLO"))||safeRead(request(0x200000))||safeRead(request(0x800000)))throw new AssertionError("Non-allowlisted read");
  byte[] anchor=new byte[LENGTH];for(int i=0;i<LENGTH;i++)anchor[i]=(byte)Integer.parseInt(ANCHOR.substring(i*2,i*2+2),16);
  reset();if(!accept(request(0x826400),anchor)||!accept(request(0x826400),anchor))throw new AssertionError("Stock anchor");anchor[7]^=1;if(accept(request(0x826400),anchor))throw new AssertionError("Changed stock anchor");
  byte[] code=new byte[LENGTH];if(!accept(request(0x4900),code)||!accept(request(0x4900),code))throw new AssertionError("Repeated range");code[8]^=1;if(accept(request(0x4900),code))throw new AssertionError("Changed repeat");
  System.out.println("Fixed stock anchor and two ROM code ranges, repeat matching and allowlist mutation checks PASS");
 }
}
