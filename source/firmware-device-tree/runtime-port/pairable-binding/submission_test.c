#include "security_ports.h"
#include <assert.h>
#include <limits.h>
#include <stdio.h>

static unsigned native_status,native_calls,config_calls,fail_config;
static unsigned cached_pairable,automatic,fixed_key,oob,io,gap_flags,bond_flags;
unsigned test_sdk_pairable_submit(void){native_calls++;return native_status;}
static unsigned configured(unsigned parameter,unsigned size,const void *value){
    const uint8_t *p=value;assert(p);config_calls++;
    if(parameter==0x202){assert(size==1&&p[0]<=1);cached_pairable=p[0];}
    else if(parameter==0x203){assert(size==2&&p[0]==1&&!p[1]);gap_flags=1;}
    else if(parameter==0x204){assert(size==1&&p[0]==3);io=3;}
    else if(parameter==0x205){assert(size==1&&!p[0]);oob=0;}
    else if(parameter==0x212){assert(size==1&&!p[0]);fixed_key=0;}
    else if(parameter==0x213){assert(size==1&&!p[0]);automatic=0;}
    else {assert(parameter==0x214&&size==2&&p[0]==1&&!p[1]);bond_flags=1;}
    return config_calls==fail_config?1:0;
}
unsigned sec_hal_gap_set(unsigned p,unsigned n,const void *v){return configured(p,n,v);}
unsigned sec_hal_bond_set(unsigned p,unsigned n,const void *v){return configured(p,n,v);}
static void reset(void){native_calls=config_calls=fail_config=0;native_status=0;cached_pairable=automatic=fixed_key=oob=1;io=0;gap_flags=bond_flags=13;}
int main(void){
    unsigned checks=0;
    reset();assert(sec_port_apply_pairable(0)==PAIR_FAILED&&!native_calls);checks++;
    for(unsigned token=1;token<=2;token++){
        reset();assert(sec_port_apply_pairable(token)==PAIR_PENDING&&native_calls==1);checks++;
    }
    reset();assert(sec_port_apply_pairable(UINT32_MAX)==PAIR_PENDING&&native_calls==1);checks++;
    const unsigned failures[]={1,2,3,255,256,UINT_MAX};
    for(unsigned i=0;i<sizeof(failures)/sizeof(*failures);i++){
        reset();native_status=failures[i];assert(sec_port_apply_pairable(42)==PAIR_FAILED&&native_calls==1);checks++;
    }
    const struct pair_ports *api=sec_pairing_ports();struct pair_activation s;
    reset();assert(sec_port_boot_config()&&config_calls==7&&!cached_pairable&&!automatic&&!fixed_key&&!oob&&io==3&&gap_flags==1&&bond_flags==1&&!native_calls);checks++;
    reset();assert(api->configure(1)&&config_calls==8&&cached_pairable&&!automatic&&!fixed_key&&!oob&&io==3&&gap_flags==1&&bond_flags==1&&!native_calls);checks++;
    for(unsigned fail=1;fail<=7;fail++){
        reset();fail_config=fail;pair_init(&s);
        assert(!pair_request(&s,api,1,100)&&s.fault&&!s.pending&&!pair_is_open(&s)&&!native_calls);checks++;
    }
    reset();pair_init(&s);assert(pair_request(&s,api,1,100));
    assert(s.token==1&&s.pending&&s.phase==PAIR_CLOSING&&!pair_is_open(&s)&&native_calls==1&&!cached_pairable);checks++;
    pair_tick(&s,api,5099);assert(s.pending&&!s.fault&&!pair_is_open(&s)&&native_calls==1);checks++;
    pair_tick(&s,api,5100);assert(s.pending&&s.fault&&!s.desired&&!pair_is_open(&s)&&native_calls==1);checks++;
    pair_complete(&s,api,s.token+1,1,5101);assert(s.pending&&s.token==1&&!pair_is_open(&s)&&native_calls==1);checks++;
    assert(pair_request(&s,api,0,5102)&&s.pending&&!s.desired&&!pair_is_open(&s)&&native_calls==1);checks++;
    reset();native_status=1;pair_init(&s);assert(!pair_request(&s,api,1,100));
    assert(s.fault&&!s.pending&&!s.desired&&s.phase==PAIR_FAULT&&!pair_is_open(&s)&&native_calls==1);checks++;
    puts("Pairable submission host PASS:25 checks; modeled SDK invocation, pending-only acceptance, failure/token/configure/timeout guards.");
    assert(checks==25);return 0;
}
