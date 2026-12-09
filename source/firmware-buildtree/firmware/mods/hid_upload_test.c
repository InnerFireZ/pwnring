#include "hid_upload.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
static void seal(uint8_t *p){unsigned n=0;for(unsigned i=0;i<15;i++)n+=p[i];p[15]=(uint8_t)n;}
static void word(uint8_t *p,unsigned n){p[0]=(uint8_t)n;p[1]=(uint8_t)(n>>8);}
int main(int argc,char **argv) {
 assert(argc==2);uint8_t profile[ORBIT_HID_PROFILE],p[16]={0x72,0xf3,1,1};
 FILE *f=fopen(argv[1],"rb");assert(f);unsigned size=(unsigned)fread(profile,1,sizeof(profile),f);fclose(f);
 struct orbit_hid h;struct orbit_upload u={0};orbit_hid_init(&h);assert(orbit_hid_valid(profile,size));
 word(p+5,size);p[7]=1;seal(p);
 assert(orbit_upload_command(&u,&h,p,0)==4 && !u.active && !h.length);
 assert(!orbit_upload_command(&u,&h,p,1) && u.active && !h.length);
 p[2]=3;seal(p);assert(orbit_upload_command(&u,&h,p,1)==3 && !h.length);
 for(unsigned off=0;off<size;) {
  unsigned n=size-off;if(n>7)n=7;memset(p,0,sizeof(p));p[0]=0x72;p[1]=0xf3;p[2]=2;word(p+3,off+2);word(p+5,off);p[7]=(uint8_t)n;memcpy(p+8,profile+off,n);seal(p);
  assert(orbit_upload_command(&u,&h,p,0)==4 && u.received==off);
  p[15]^=1;assert(orbit_upload_command(&u,&h,p,1)==2 && u.received==off);p[15]^=1;
  assert(!orbit_upload_command(&u,&h,p,1) && u.received==off+n);
  assert(!orbit_upload_command(&u,&h,p,1) && u.received==off+n);
  p[8]^=1;seal(p);assert(orbit_upload_command(&u,&h,p,1)==3);p[8]^=1;seal(p);
  off+=n;
 }
 memset(p,0,sizeof(p));p[0]=0x72;p[1]=0xf3;p[2]=3;p[3]=250;seal(p);
 assert(!orbit_upload_command(&u,&h,p,1) && h.length==size && !u.active && !h.armed && !h.mode);
 assert(orbit_upload_command(&u,&h,p,1)==3);
 assert(orbit_hid_enter(&h));p[2]=1;word(p+5,size);p[7]=1;seal(p);
 assert(orbit_upload_command(&u,&h,p,1)==3);
 orbit_hid_exit(&h);assert(!orbit_upload_command(&u,&h,p,1));
 assert(!h.length && !h.armed);u.active=0;u.received=0;
 p[2]=2;seal(p);assert(orbit_upload_command(&u,&h,p,1)==2 && !h.length);
 puts("HID upload PASS: max profile, ownership, CRC framing, order, duplicate chunks, commit and no automatic execution");
}
