#include <stdint.h>
#include <assert.h>
#include <string.h>
#include <stdio.h>
static uintptr_t test_address(unsigned address);
#define FN(a,t) ((t)test_address(a))
#include "security_ports.c"
static unsigned active=1,resolve_ok=1,query_status,key_level=8,address_type;
static uint8_t address[6],resolved[7];
static unsigned calls,open_calls,fail_at=99,shown,confirm_cause,disconnects;
static uint32_t passkey;
static unsigned query(unsigned c,void *out){(void)c;*(uint8_t *)out=key_level;return query_status;}
static unsigned get_address(unsigned c,uint8_t *a,uint8_t *t){(void)c;memcpy(a,address,6);*t=address_type;return active;}
static unsigned resolve(const uint8_t *a,uint8_t *out,uint8_t *type){(void)a;memcpy(out,resolved,6);*type=resolved[6];return resolve_ok;}
static unsigned set(unsigned p,unsigned n,const void *v){
 if(p==0x203 || p==0x214)assert(n==2 && *(const uint16_t *)v==0x0d);else assert(n==1);
 if(p==0x202 && *(const uint8_t *)v)open_calls++;
 return calls++==fail_at?3:0;
}
static unsigned get_passkey(unsigned c,void *out){(void)c;*(uint32_t *)out=passkey;return query_status;}
int orbit_security_show_passkey(uint32_t key){assert(key==passkey);shown++;return 1;}
static unsigned confirm(unsigned c,unsigned cause){(void)c;confirm_cause=cause;return 0;}
static unsigned input(unsigned c,unsigned key,unsigned cause){assert(key==0);return confirm(c,cause);}
static unsigned disconnect(unsigned c){(void)c;disconnects++;return 0;}
static uintptr_t test_address(unsigned a){
 switch(a){
 case 0x83d0d8:return(uintptr_t)query;
 case 0x81ecd0:return(uintptr_t)get_address;
 case 0x83d1f2:return(uintptr_t)resolve;
 case 0x83c7c2:case 0x83cfa8:return(uintptr_t)set;
 case 0x83cfec:return(uintptr_t)get_passkey;
 case 0x83d04a:case 0x83d034:return(uintptr_t)confirm;
 case 0x83d002:return(uintptr_t)input;
 case 0x83ce32:return(uintptr_t)disconnect;
 default:assert(0);return 0;
 }
}
int main(void){
 uint8_t out[7];address[0]=9;
 address_type=0;assert(sec_port_identity(0,out) && out[0]==9 && out[6]==0);
 address_type=2;assert(sec_port_identity(0,out) && out[6]==0);
 address[5]=0xc0;address_type=1;assert(sec_port_identity(0,out) && out[6]==1);
 address_type=3;assert(sec_port_identity(0,out) && out[6]==1);
 address_type=1;address[5]=0x40;resolved[0]=7;resolved[6]=0;
 assert(sec_port_identity(0,out) && out[0]==7 && out[6]==0);
 resolved[6]=1;assert(!sec_port_identity(0,out));resolved[5]=0xc0;assert(sec_port_identity(0,out));
 resolved[6]=2;assert(!sec_port_identity(0,out));resolved[6]=0;
 resolve_ok=0;assert(!sec_port_identity(0,out));resolve_ok=1;
 address[5]=0;assert(!sec_port_identity(0,out));address[5]=0x80;assert(!sec_port_identity(0,out));
 address_type=4;assert(!sec_port_identity(0,out));address_type=0;active=0;assert(!sec_port_identity(0,out));active=1;
 assert(sec_port_level(0)==8);query_status=3;assert(sec_port_level(0)==0);query_status=0;
 for(unsigned n=0;n<6;n++){calls=open_calls=0;fail_at=n;assert(!sec_port_pairable(1) && !open_calls);}
 calls=open_calls=0;fail_at=99;assert(sec_port_pairable(1) && open_calls==1);
 calls=open_calls=0;assert(sec_port_pairable(0) && calls==1 && !open_calls);
 assert(sec_port_display_passkey(0) && shown==1);passkey=999999;assert(sec_port_display_passkey(0));
 passkey=1000000;assert(!sec_port_display_passkey(0) && shown==2);
 passkey=1;query_status=3;assert(!sec_port_display_passkey(0) && shown==2);
 sec_port_pair_reply(0,6,1);assert(confirm_cause==1);sec_port_pair_reply(0,6,0);assert(confirm_cause==2);
 sec_port_pair_reply(0,7,1);assert(confirm_cause==2);sec_port_pair_reply(0,10,1);assert(confirm_cause==2);
 sec_port_pair_reply(0,8,0);sec_port_pair_reply(0,9,0);assert(disconnects==2);
 puts("Security ports PASS with mocked verified APIs; no device access");
}
