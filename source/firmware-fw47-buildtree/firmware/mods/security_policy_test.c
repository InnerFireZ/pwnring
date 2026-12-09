#include "security_policy.h"
#include <assert.h>
#include <string.h>
#include <stdio.h>
static unsigned level;static int identity_ok,pair_ok,display_ok,pairable,accept,replies,disconnects;
static uint8_t identity[7];
unsigned sec_port_level(unsigned c){(void)c;return level;}
int sec_port_identity(unsigned c,uint8_t out[7]){(void)c;memcpy(out,identity,7);return identity_ok;}
int sec_port_pairable(int enabled){pairable=enabled && pair_ok;return !enabled || pair_ok;}
int sec_port_display_passkey(unsigned c){(void)c;return display_ok;}
void sec_port_pair_reply(unsigned c,unsigned e,int a){(void)c;(void)e;accept=a;replies++;}
void sec_port_disconnect(unsigned c){(void)c;disconnects++;}
static void event(struct sec_state *s,unsigned e,unsigned c,unsigned state,unsigned status,uint32_t now){uint8_t m[8]={0,0,(uint8_t)e,0,(uint8_t)c,(uint8_t)state,(uint8_t)status,(uint8_t)(status>>8)};sec_gap(s,m,now);}
int main(void){
 struct sec_state s;pair_ok=identity_ok=display_ok=1;identity[0]=1;level=8;
 sec_init(&s);assert(!pairable && sec_role(&s,0)==SEC_NONE);
 event(&s,2,0,2,0,0);assert(!sec_request_owner_claim(&s,0,0));event(&s,5,0,1,0,0);assert(sec_request_owner_claim(&s,0,0));assert(sec_role(&s,0)==SEC_NONE);
 assert(sec_confirm_owner_physical(&s,0));assert(sec_role(&s,0)==SEC_OWNER);
 event(&s,5,0,1,3,0);assert(sec_role(&s,0)==SEC_NONE);event(&s,5,0,1,0,0);assert(sec_role(&s,0)==SEC_OWNER);
 for(unsigned bad=0;bad<9;bad++)if(bad!=5 && bad!=8){level=bad;assert(sec_role(&s,0)==SEC_NONE);assert(!sec_request_owner_claim(&s,0,0));}
 level=8;identity_ok=0;assert(sec_role(&s,0)==SEC_NONE);identity_ok=1;
 assert(sec_request_owner_claim(&s,0,0));sec_disconnect(&s);assert(!sec_confirm_owner_physical(&s,0));
 event(&s,2,0,2,0,0);assert(sec_role(&s,0)==SEC_NONE);event(&s,5,0,1,0,0);assert(sec_role(&s,0)==SEC_OWNER);
 identity[0]=2;assert(sec_role(&s,0)==SEC_NONE);assert(!sec_request_owner_claim(&s,0,0));
 event(&s,6,0,0,0,0);assert(!accept);
 assert(sec_open_physical_window(&s,100));assert(pairable);
 event(&s,5,0,1,0,100);assert(sec_role(&s,0)==SEC_NONE && pairable);
 event(&s,10,0,0,0,101);assert(!accept);
 event(&s,7,0,0,0,101);assert(!accept);
 event(&s,8,0,0,0,101);assert(!accept);
 event(&s,9,0,0,0,101);assert(!accept);
 event(&s,6,1,0,0,101);assert(!accept);
 event(&s,6,0,0,0,101);assert(accept);
 display_ok=0;event(&s,6,0,0,0,101);assert(!accept);display_ok=1;
 event(&s,6,0,0,0,101);event(&s,5,0,1,0,102);assert(sec_role(&s,0)==SEC_HOST && !pairable);
 assert(!sec_request_owner_claim(&s,0,0));
 sec_disconnect(&s);event(&s,2,0,2,0,0);assert(sec_role(&s,0)==SEC_NONE);event(&s,5,0,1,0,0);assert(sec_role(&s,0)==SEC_HOST);
 identity[0]=3;assert(sec_open_physical_window(&s,UINT32_MAX-100));
 sec_tick(&s,59898);assert(pairable);sec_tick(&s,59899);assert(!pairable && disconnects==1);
 assert(!sec_open_physical_window(&s,10) || pairable);pair_ok=0;assert(!sec_open_physical_window(&s,20) && !s.window);pair_ok=1;
 sec_init(&s);event(&s,2,0,2,0,0);assert(sec_role(&s,0)==SEC_NONE);event(&s,5,0,1,0,0);assert(sec_request_owner_claim(&s,0,0));
 ++s.generation;assert(!sec_confirm_owner_physical(&s,0));
 assert(sec_request_owner_claim(&s,0,0));assert(!sec_confirm_owner_physical(&s,60000));
 assert(replies==9);printf("Security policy PASS; state=%zu bytes; hardware ports remain unimplemented\n",sizeof(s));
}
