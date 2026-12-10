#!/usr/bin/env python3
"""Actual IC12 vendor-output fixtures; no production image generation or approval."""
from pathlib import Path
import hashlib,struct,subprocess,tempfile
ROOT=Path(__file__).resolve().parents[1];PROJECT=ROOT.parent;SRC=ROOT/'src/com/bako/ringlab';ORACLE=PROJECT/'firmware/r11c-owned/package-review/vendor-oracle'
sha=lambda b:hashlib.sha256(b).hexdigest()
raw=(ORACLE/'trial-crc.bin').read_bytes();assert sha(raw)=='2fb838a424cc34eb7e08a4660b0cdf154ff976caf2c7089159d00b810dd9151f'
withdrawn=PROJECT/'firmware/r11c-owned/dist/RT11C_1.04.01_251215.UNAPPROVED.bin';old=withdrawn.read_bytes();assert sha(old)=='134b74b9a83c0899d734e0754e2a8dd12ece2d12f3ab798e273ff838e287d42e'
wrapped=bytearray(old[:80])+raw;struct.pack_into('<I',wrapped,12,sum(raw)&0xffffffff)
java=r'''import com.bako.ringlab.*;import java.nio.file.*;import java.util.*;
public class NormalImageIntegrityCheck {
 static int checks;static void check(boolean v){checks++;if(!v)throw new AssertionError("check"+checks);}
 static void outer(byte[] b){long sum=0;for(int i=80;i<b.length;i++)sum+=b[i]&255;for(int i=0;i<4;i++)b[12+i]=(byte)(sum>>(8*i));}
 static void reject(byte[] b){try{FirmwareImage.parse(b);throw new AssertionError("bad application checksum/header accepted");}catch(IllegalArgumentException expected){checks++;}}
 public static void main(String[] a)throws Exception {
  for(int i=0;i<3;i++){byte[] b=Files.readAllBytes(Paths.get(a[i]));FirmwareImage image=FirmwareImage.parse(b);check(image.hardware.equals("RT11C_V1.0")&&Arrays.equals(image.bytes(),b));check(!image.applicationCrcPresent&&!image.isApprovedFor("30:31:47:33:13:04",image.hardware,"RT11C_1.00.12_250610"));}
  byte[] crc=Files.readAllBytes(Paths.get(a[3]));check((crc[86]&255)==0&&(crc[87]&255)==0x2c);check(FirmwareImage.parse(crc).applicationCrcPresent);for(int i=452;i<484;i++)check((crc[i]&255)==255);
  reject(Files.readAllBytes(Paths.get(a[4])));
  byte[] b=crc.clone();b[86]=b[87]=0;outer(b);reject(b); // CRC zero is a SHA selection, never a validation bypass.
  b=crc.clone();b[86]^=1;outer(b);reject(b);
  for(int at:new int[]{92,831,1088,crc.length-1}){b=crc.clone();b[at]^=1;outer(b);reject(b);}
  byte[] sha=Files.readAllBytes(Paths.get(a[2]));for(int at:new int[]{92,451,452,483,484,831,1088,sha.length-1}){b=sha.clone();b[at]^=1;outer(b);reject(b);}
  for(int at:new int[]{0x52,0x58,0x6c,0x78}){b=sha.clone();b[at]^=0x40;outer(b);reject(b);}
  check(Arrays.equals(FirmwareTransfer.frame(1,new byte[0]),new byte[]{(byte)0xbc,1,0,0,(byte)0xff,(byte)0xff}));
  System.out.println("Vendor normal image integrity PASS:"+checks+" checks; both originals and genuine vendor SHA/CRC outputs, withdrawn134b rejected,covered bytes/meta mutations,CRC0-SHA and unchanged ARCwire.");
 }
}'''
with tempfile.TemporaryDirectory(prefix='pwn-normal-images-',dir='/tmp') as d:
 p=Path(d);(p/'vendor-crc.bin').write_bytes(wrapped);(p/'NormalImageIntegrityCheck.java').write_text(java)
 subprocess.run(['javac','--release','8','-d',d,str(SRC/'Protocol.java'),str(SRC/'FirmwareImage.java'),str(SRC/'FirmwareTransfer.java'),str(p/'NormalImageIntegrityCheck.java')],check=True,timeout=30)
 subprocess.run(['java','-cp',d,'NormalImageIntegrityCheck',str(PROJECT/'firmware/original/R11C_1304/RT11C_1.00.12_250610.bin'),str(PROJECT/'firmware/original/R11C_1304/RT11C_1.00.17_251215.bin'),str(PROJECT/'firmware/r11c-owned/dist/RT11C_1.04.01_251215.VENDOR_SHA.UNAPPROVED.bin'),str(p/'vendor-crc.bin'),str(withdrawn)],check=True,timeout=30)
