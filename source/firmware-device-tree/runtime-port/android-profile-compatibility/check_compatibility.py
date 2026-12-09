#!/usr/bin/env python3
"""Actual Java compiler -> actual C upload receiver -> explicit host-only execution."""
from pathlib import Path
import hashlib,json,os,subprocess,tempfile
HERE=Path(__file__).resolve().parent;H=HERE.parent;ROOT=H.parents[2];MODS=ROOT/'firmware/mods';JAVA=ROOT/'android/src/com/bako/ringlab/HidScript.java'
sha=lambda p:hashlib.sha256(p.read_bytes()).hexdigest()
JAVA_DRIVER=r'''
import com.bako.ringlab.HidScript;
import java.nio.file.*;
public final class CompileProfiles {
 public static void main(String[] args)throws Exception {
  Path out=Paths.get(args[0]);
  StringBuilder ascii=new StringBuilder("STRING ");for(char c=32;c<=126;c++)ascii.append(c);
  StringBuilder max=new StringBuilder("STRING ");for(int i=0;i<512;i++)max.append('a');
  String[] source={ascii.toString(),"CTRL SHIFT A\nALT SHIFT B\nGUI SHIFT C\nDELAY 125\nENTER",max.toString()};
  for(int target=1;target<=3;target++)for(int kind=0;kind<source.length;kind++){
   HidScript.Compiled p=HidScript.compile("ORBIT_KEYS",target,source[kind]);
   Files.write(out.resolve("t"+target+"-k"+kind+".ohid"),p.bytes());
  }
  try {HidScript.compile("ORBIT_KEYS",1,max.toString()+"a");throw new AssertionError("513 instructions accepted");}
  catch(IllegalArgumentException expected){}
 }
}
'''
C_DRIVER=r'''
#include "hid_upload.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
static unsigned checks,packets,reports,presses,crc_rejects;
#define CHECK(x) do {checks++;if(!(x)){fprintf(stderr,"line%d: %s\n",__LINE__,#x);abort();}}while(0)
static void seal(uint8_t p[16]){unsigned n=0;for(unsigned i=0;i<15;i++)n+=p[i];p[15]=(uint8_t)n;}
static void header(uint8_t p[16],unsigned op,unsigned token){memset(p,0,16);p[0]=0x72;p[1]=0xf3;p[2]=(uint8_t)op;p[3]=(uint8_t)token;p[4]=(uint8_t)(token>>8);}
static unsigned send(struct orbit_upload *u,struct orbit_hid *h,uint8_t p[16],int owner){seal(p);packets++;return orbit_upload_command(u,h,p,owner);}
static void no_execution(struct orbit_hid *h){uint8_t r[8];CHECK(!h->running&&!h->armed&&!h->mode&&!h->neutral);CHECK(!orbit_hid_poll(h,100,r));CHECK(!orbit_hid_poll(h,60000,r));CHECK(!orbit_hid_start(h,100));}
static void upload(struct orbit_hid *h,const uint8_t *bytes,unsigned size,int bad){
 struct orbit_upload u={0};uint8_t p[16];unsigned token=1;
 orbit_hid_init(h);orbit_hid_connected(h,1);uint8_t r[8];CHECK(orbit_hid_poll(h,0,r)==1);for(unsigned i=0;i<8;i++)CHECK(r[i]==0);reports++;orbit_hid_sent(h,0);
 header(p,1,token++);p[5]=(uint8_t)size;p[6]=(uint8_t)(size>>8);p[7]=1;
 CHECK(send(&u,h,p,0)==4&&!u.active&&!h->length);CHECK(send(&u,h,p,1)==0);no_execution(h);
 for(unsigned off=0;off<size;){unsigned n=size-off<7?size-off:7;header(p,2,token++);p[5]=(uint8_t)off;p[6]=(uint8_t)(off>>8);p[7]=(uint8_t)n;memcpy(p+8,bytes+off,n);CHECK(send(&u,h,p,1)==0);off+=n;CHECK(u.received==off);no_execution(h);}
 header(p,3,token);unsigned result=send(&u,h,p,1);CHECK(result==(bad?2u:0u));CHECK(!u.active);CHECK(h->length==(bad?0u:size));no_execution(h);
 if(bad){crc_rejects++;return;}CHECK(memcmp(h->profile,bytes,size)==0);
}
static void key(struct orbit_hid *h,uint32_t *now,unsigned mods,unsigned usage){
 uint8_t r[8];CHECK(orbit_hid_poll(h,*now,r)==1);CHECK(r[0]==mods&&r[1]==0&&r[2]==usage);for(unsigned i=3;i<8;i++)CHECK(r[i]==0);reports++;presses++;
 orbit_hid_sent(h,*now);CHECK(!orbit_hid_poll(h,*now+39,r));CHECK(orbit_hid_poll(h,*now+40,r)==1);for(unsigned i=0;i<8;i++)CHECK(r[i]==0);reports++;
 orbit_hid_sent(h,*now+40);CHECK(!orbit_hid_poll(h,*now+79,r));*now+=80;
}
/* Independent US-English report expectation, not a second profile encoder. */
static unsigned ascii_usage(unsigned c){
 if(c>='a'&&c<='z')return 4+c-'a';if(c>='A'&&c<='Z')return 0x200+4+c-'A';if(c>='1'&&c<='9')return 30+c-'1';
 switch(c){case ' ':return 44;case '!':return 0x200+30;case '"':return 0x200+52;case '#':return 0x200+32;case '$':return 0x200+33;case '%':return 0x200+34;case '&':return 0x200+36;case '\'':return 52;case '(':return 0x200+38;case ')':return 0x200+39;case '*':return 0x200+37;case '+':return 0x200+46;case ',':return 54;case '-':return 45;case '.':return 55;case '/':return 56;case '0':return 39;case ':':return 0x200+51;case ';':return 51;case '<':return 0x200+54;case '=':return 46;case '>':return 0x200+55;case '?':return 0x200+56;case '@':return 0x200+31;case '[':return 47;case '\\':return 49;case ']':return 48;case '^':return 0x200+35;case '_':return 0x200+45;case '`':return 53;case '{':return 0x200+47;case '|':return 0x200+49;case '}':return 0x200+48;case '~':return 0x200+53;default:abort();}
}
static void execute(struct orbit_hid *h,unsigned kind){
 uint8_t r[8];CHECK(!orbit_hid_arm(h));CHECK(orbit_hid_enter(h));CHECK(!orbit_hid_start(h,0));CHECK(orbit_hid_poll(h,0,r)==1);for(unsigned i=0;i<8;i++)CHECK(r[i]==0);reports++;orbit_hid_sent(h,0);
 CHECK(!orbit_hid_start(h,0));CHECK(!h->running);/* Explicit modeled physical action follows. */
 CHECK(orbit_hid_arm(h));CHECK(orbit_hid_start(h,1000));uint32_t now=1000;
 if(kind==0){for(unsigned c=32;c<=126;c++){unsigned k=ascii_usage(c);key(h,&now,k>>8,k&255);}}
 else if(kind==1){key(h,&now,3,4);key(h,&now,6,5);key(h,&now,10,6);CHECK(!orbit_hid_poll(h,now,r));CHECK(!orbit_hid_poll(h,now+124,r));now+=125;key(h,&now,0,40);}
 else {for(unsigned i=0;i<512;i++)key(h,&now,0,4);}
 CHECK(!orbit_hid_poll(h,now,r));CHECK(!h->running&&h->status==HID_DONE&&h->pc==h->length);CHECK(!orbit_hid_poll(h,now+1000,r));
}
int main(int argc,char **argv){
 CHECK(argc==2);for(unsigned target=1;target<=3;target++)for(unsigned kind=0;kind<3;kind++){
  char path[4096];CHECK(snprintf(path,sizeof(path),"%s/t%u-k%u.ohid",argv[1],target,kind)>0);FILE *f=fopen(path,"rb");CHECK(f!=NULL);uint8_t bytes[ORBIT_HID_PROFILE+1];size_t n=fread(bytes,1,sizeof(bytes),f);CHECK(!ferror(f)&&feof(f));CHECK(fclose(f)==0);
  unsigned program=kind==0?285:kind==1?15:1536;unsigned duration=kind==0?7600:kind==1?445:40960;
  CHECK(n==40+program&&bytes[5]==target&&bytes[6]==1);CHECK((bytes[32]|((unsigned)bytes[33]<<8))==program);CHECK((bytes[34]|((uint32_t)bytes[35]<<8)|((uint32_t)bytes[36]<<16)|((uint32_t)bytes[37]<<24))==duration);
  CHECK(orbit_hid_valid(bytes,n));struct orbit_hid h;upload(&h,bytes,(unsigned)n,0);execute(&h,kind);
  bytes[38]^=1;CHECK(!orbit_hid_valid(bytes,n));upload(&h,bytes,(unsigned)n,1);
 }
 CHECK(presses==1833&&crc_rejects==9);printf("{\"checks\":%u,\"wire_packets\":%u,\"reports\":%u,\"press_reports\":%u,\"crc_rejections\":%u,\"profiles\":9}\n",checks,packets,reports,presses,crc_rejects);return 0;
}
'''

def main():
 pins=json.loads((H/'release-status.json').read_text())['sources_sha256'];protected={str(H/'release-status.json'):sha(H/'release-status.json')}
 for p in [MODS/'hid_core.c',MODS/'hid_core.h',MODS/'hid_upload.c',MODS/'hid_upload.h']:
  assert pins[str(p.relative_to(ROOT))]==sha(p)
 assert len(pins)==195 and all(sha(ROOT/p)==v for p,v in pins.items())
 commands=[]
 def run(args):
  args=list(map(str,args));commands.append(args);r=subprocess.run(args,capture_output=True,text=True,timeout=60,env={**os.environ,'ASAN_OPTIONS':'detect_leaks=1:abort_on_error=1','UBSAN_OPTIONS':'halt_on_error=1'})
  assert r.returncode==0,r.stdout+r.stderr
  return r.stdout.strip()
 with tempfile.TemporaryDirectory(prefix='pwn-android-profile-',dir='/tmp') as tmp:
  temp=Path(tmp);(temp/'CompileProfiles.java').write_text(JAVA_DRIVER);(temp/'receiver.c').write_text(C_DRIVER)
  run(['javac','--release','8','-d',temp,JAVA,temp/'CompileProfiles.java']);run(['java','-cp',temp,'CompileProfiles',temp])
  manifest={p.name:dict(bytes=p.stat().st_size,sha256=sha(p)) for p in sorted(temp.glob('*.ohid'))};assert len(manifest)==9
  # Portable core CRC is real supplied C; canonical native-CRC route is a separate existing proof.
  run(['/usr/bin/clang','-std=c11','-O1','-g','-Wall','-Wextra','-Werror','-fsanitize=address,undefined','-fno-omit-frame-pointer','-DPWNRING_R11C_HOT_LAYOUT','-I',MODS,temp/'receiver.c',MODS/'hid_upload.c',MODS/'hid_core.c','-o',temp/'receiver'])
  result=json.loads(run([temp/'receiver',temp]))
 assert all(sha(Path(p))==v for p,v in protected.items()) and all(sha(ROOT/p)==v for p,v in pins.items())
 receipt=dict(passed=True,results=result,source_sha256={str(p.relative_to(ROOT)):sha(p) for p in [JAVA,MODS/'hid_core.c',MODS/'hid_core.h',MODS/'hid_upload.c',MODS/'hid_upload.h']},
  checker_sha256=sha(Path(__file__)),java_harness_sha256=hashlib.sha256(JAVA_DRIVER.encode()).hexdigest(),c_harness_sha256=hashlib.sha256(C_DRIVER.encode()).hexdigest(),profiles=manifest,
  pipeline='actual HidScript.compile bytes ->7-byte DATA through actual orbit_upload_command ->COMMIT ->explicit modeled physical arm/start ->actual orbit_hid_poll/sent reports',
  scenarios=['all95 printable US ASCII','CTRL/SHIFT/ALT/GUI modifier combinations;125ms DELAY;ENTER','512 three-byte key instructions:1536 program+40 header=1576 bytes'],targets=[1,2,3],
  no_execution_during_upload_or_commit=True,arm_and_start_required=True,malformed_profile_crc_rejected=True,sanitizers=['address','undefined'],
  owner_authorized_is_explicit_model=True,physical_button_is_explicit_direct_core_call=True,report_acceptance_is_explicit_core_sent_call=True,
  actual_firmware_upload_and_core_sources_unchanged=True,profile_encoder_is_actual_android_compiler=True,wire_frame_constructor_is_host_harness=True,
  crc_branch='actual portable core CRC; selected target native CRC remains separately qualified by existing stock17_crc_check',
  prior_partial_checks='check_components.py/check_hid.py feed Java outputs to upload and executor separately; neither exercises uploaded same-instance profile into expected execution for all3 targets',
  commands=commands,temporary_artifacts_removed=True,canonical195_inputs_unchanged=True,firmware_link_invoked=False,native_radio_auth_lifecycle_rom_executed=False,hardware_proven=False,flash_ready=False)
 (HERE/'checks.json').write_text(json.dumps(receipt,indent=2)+'\n');print(json.dumps(result,indent=2))
if __name__=='__main__':main()
