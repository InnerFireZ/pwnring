#include "security_ports.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
static unsigned calls,fail_at=99,apply_calls,replies,last_event,last_cause;
static uint8_t pairable,automatic,io,fixed,oob;
static uint16_t gap_flags,bond_flags;
static unsigned set(unsigned parameter,unsigned size,const void *value,int bond){
    if(calls++==fail_at)return 3;
    if(parameter==0x203||parameter==0x214){assert(size==2);if(bond)bond_flags=*(const uint16_t *)value;else gap_flags=*(const uint16_t *)value;}
    else {assert(size==1);uint8_t v=*(const uint8_t *)value;
        if(parameter==0x202)pairable=v;else if(parameter==0x213)automatic=v;else if(parameter==0x204)io=v;
        else if(parameter==0x212)fixed=v;else if(parameter==0x205)oob=v;else assert(0);
    }
    return 0;
}
unsigned sec_hal_gap_set(unsigned p,unsigned n,const void *v){assert(p==0x202||p==0x203||p==0x204||p==0x205);return set(p,n,v,0);}
unsigned sec_hal_bond_set(unsigned p,unsigned n,const void *v){assert(p==0x212||p==0x213||p==0x214);return set(p,n,v,1);}
unsigned sec_hal_get_level(unsigned conn,uint8_t *level){assert(conn==0);*level=7;return 0;}
int sec_hal_resolved_identity(unsigned conn,uint8_t out[7]){assert(conn==0);memset(out,0,7);out[0]=1;return 1;}
int sec_hal_link_context(unsigned conn,uint8_t out[7]){assert(conn==0);memset(out,0,7);out[0]=2;out[5]=0x40;out[6]=1;return 1;}
unsigned sec_hal_pair_reply(unsigned conn,unsigned event,unsigned cause){assert(conn==0);replies++;last_event=event;last_cause=cause;return 0;}
enum pair_result sec_port_apply_pairable(uint32_t token){assert(token==42);apply_calls++;return PAIR_PENDING;}
static void reset(void){calls=0;fail_at=99;pairable=automatic=fixed=oob=1;io=0;gap_flags=bond_flags=0x0d;}
int main(void){
    reset();assert(sec_port_boot_config()&&!pairable&&!automatic&&!fixed&&!oob&&io==3&&gap_flags==1&&bond_flags==1&&!apply_calls);
    const struct pair_ports *api=sec_pairing_ports();reset();assert(api->configure(1)&&calls==8&&pairable&&!automatic&&!fixed&&!oob&&io==3&&gap_flags==1&&bond_flags==1);
    assert(api->apply(42)==PAIR_PENDING&&apply_calls==1);calls=0;automatic=1;assert(api->configure(0)&&calls==7&&!pairable&&!automatic);
    for(unsigned i=0;i<8;i++){reset();fail_at=i;assert(!api->configure(1));if(i==0)assert(!automatic);}
    for(unsigned event=6;event<=10;event++)for(int accept=0;accept<=1;accept++){
        unsigned before=replies;sec_port_pair_reply(0,event,accept);assert(replies==before+1&&last_event==event&&last_cause==(event==10&&accept?1u:2u));
    }
    uint8_t id[7];assert(sec_port_level(0)==7&&sec_port_identity(0,id)&&id[0]==1&&id[6]==0);
    assert(sec_port_link_context(0,id)&&id[0]==2&&id[6]==1);
    puts("No-display ports PASS: stock IO3/bonding1, no added MITM/SC/OOB/fixed passkey/automatic requests, Just Works-only acceptance, explicit unbound completion and no display API");
}
