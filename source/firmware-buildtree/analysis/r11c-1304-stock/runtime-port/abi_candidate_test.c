#include "abi_candidate.h"
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
static unsigned calls,app,ordered,damage,status,width=1,level=7,type=1,fault,published,old;
static uint8_t captured[8];static const uint8_t *original;
int candidate_require_app_io(void){return app;}
int candidate_require_ordered_producer(const uint8_t message[8]){assert(message!=original);return ordered;}
int candidate_publish_gap_copy(const uint8_t message[8]){assert(message!=original);memset((void *)original,0xee,8);memcpy(captured,message,8);published++;return 1;}
int candidate_old_le_callback(uint8_t kind,const void *data){assert(kind==0x55&&data==(void *)(uintptr_t)1);old++;return 37;}
void runtime_mark_queue_fault(void){fault++;}
static void enum_write(void *out,unsigned value){assert(!((uintptr_t)out&3));if(width==1)*(uint8_t *)out=value;else *(uint32_t *)out=value;}
unsigned candidate_native_stored_level(unsigned conn,void *out){assert(conn==3);calls++;enum_write(out,level);return status;}
int candidate_native_raw_address(unsigned conn,uint8_t address[6],uint8_t *out){assert(conn==3);calls++;for(unsigned i=0;i<6;i++)address[i]=i+1;*out=type;if(damage)address[6]=0;return status==0;}
int candidate_native_resolve(const uint8_t rpa[6],uint8_t address[6],void *out){assert(rpa[5]==0x40);calls++;memset(address,0,6);address[5]=0xc0;enum_write(out,type);return status==0;}
unsigned candidate_native_authenticate(unsigned conn){assert(conn==3);calls++;return status;}
#define REPLY(name,event) unsigned candidate_native_reject_##name(unsigned conn,unsigned cause){assert(conn==3&&cause==2);calls++;return event;}
REPLY(display,6) REPLY(oob,8) REPLY(numeric,9) REPLY(just_works,10)
unsigned candidate_native_reject_input(unsigned conn,uint32_t passkey,unsigned cause){assert(conn==3&&!passkey&&cause==2);calls++;return 7;}
int main(void){
 uint8_t out[7],saved[7];memset(saved,0xa5,7);memcpy(out,saved,7);
 assert(!pwn_candidate_stored_level(3,out)&&!pwn_candidate_raw_context(3,out)&&!pwn_candidate_resolve((uint8_t[]){0,0,0,0,0,0x40},out)&&!pwn_candidate_auth_wait(3)&&pwn_candidate_reject_pairing(3,10)==255&&!calls&&!memcmp(out,saved,7));
 app=1;for(width=1;width<=4;width+=3)assert(pwn_candidate_stored_level(3,out)&&out[0]==7);
 status=3;out[0]=0xa5;assert(!pwn_candidate_stored_level(3,out)&&out[0]==0xa5);status=0;level=6;assert(!pwn_candidate_stored_level(3,out)&&out[0]==0xa5);level=7;
 assert(pwn_candidate_raw_context(3,out)&&out[0]==1&&out[5]==6&&out[6]==1);memcpy(out,saved,7);type=255;assert(!pwn_candidate_raw_context(3,out)&&!memcmp(out,saved,7));type=1;damage=1;assert(!pwn_candidate_raw_context(3,out)&&!memcmp(out,saved,7));damage=0;
 assert(pwn_candidate_resolve((uint8_t[]){0,0,0,0,0,0x40},out)&&out[5]==0xc0&&out[6]==1);
 assert(pwn_candidate_auth_wait(3));status=4;assert(!pwn_candidate_auth_wait(3));status=0;
 for(unsigned event=6;event<=10;event++)assert(pwn_candidate_reject_pairing(3,event)==event);
 unsigned before=calls;assert(!pwn_candidate_auth_wait(255)&&pwn_candidate_reject_pairing(3,11)==255&&!pwn_candidate_raw_context(255,out)&&calls==before);
 assert(pwn_candidate_le_capture(0x55,(void *)(uintptr_t)1)==37&&old==1);
 assert(!pwn_candidate_le_capture(0xb0,0));const uint8_t *empty=0;assert(!pwn_candidate_le_capture(0xb0,&empty));
 uint8_t message[8]={0,0,5,0,3,1,0,0},expected[8];memcpy(expected,message,8);original=message;
 /* Missing ordered-source proof blocks even apparently fresh same-handle/peer data. */
 assert(!pwn_candidate_le_capture(0xb0,&original)&&fault==1&&!published&&!memcmp(message,expected,8));
 ordered=1;assert(pwn_candidate_le_capture(0xb0,&original)&&published==1&&!memcmp(captured,expected,8)&&message[0]==0xee);
 puts("ABI candidate PASS: unbound APP/source guards, byte/aligned enum staging, immutable failed outputs, reject-only no-passkey replies, auth WAIT not completion, B0 pointer-word copy and non-B0 chaining; hardware/order unverified");
}
