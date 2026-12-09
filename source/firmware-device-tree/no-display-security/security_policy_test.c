#include "security_policy.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
static struct sec_state state;
static uint8_t identity[7],link[7];
static unsigned level,applies,auth_requests,replies,display_calls;
static int boot_ok,identity_ok,link_ok,cached,active,inflight,accepted,fail_auth;
static uint32_t ticket;
unsigned sec_port_level(unsigned conn){assert(conn==0);return level;}
int sec_port_identity(unsigned conn,uint8_t out[7]){assert(conn==0);memcpy(out,identity,7);return identity_ok;}
int sec_port_link_context(unsigned conn,uint8_t out[7]){assert(conn==0);memcpy(out,link,7);return link_ok;}
int sec_port_boot_config(void){return boot_ok;}
int sec_port_authenticate(unsigned conn){assert(conn==0&&state.stack_ready);auth_requests++;return !fail_auth;}
static int configure(int enabled){cached=enabled;return 1;}
static enum pair_result apply(uint32_t token){assert(!inflight);inflight=1;ticket=token;applies++;return PAIR_PENDING;}
const struct pair_ports *sec_pairing_ports(void){static const struct pair_ports ports={configure,apply};return &ports;}
void sec_port_pair_reply(unsigned conn,unsigned event,int accept){assert(conn==0&&event>=6&&event<=10);replies++;accepted=accept;}
int orbit_security_show_passkey(uint32_t key){(void)key;display_calls++;assert(0);return 0;}
static void complete(uint32_t now){assert(inflight);inflight=0;active=cached;sec_pairing_applied(&state,ticket,1,now);}
static int event_generation(unsigned type,unsigned phase,unsigned cause,uint32_t generation,uint32_t now){
    uint8_t msg[8]={0,0,(uint8_t)type,0,0,(uint8_t)phase,(uint8_t)cause,(uint8_t)(cause>>8)};
    return sec_gap(&state,msg,generation,now);
}
static int event(unsigned type,unsigned phase,unsigned cause,uint32_t now){return event_generation(type,phase,cause,state.generation,now);}
static void reset(void){
    memset(identity,0,7);memset(link,0,7);identity[0]=1;link[0]=99;link[5]=0x40;link[6]=1;
    boot_ok=identity_ok=link_ok=1;cached=active=inflight=accepted=fail_auth=0;
    level=7;applies=auth_requests=replies=display_calls=0;sec_init(&state);
}
static void opened(void){
    sec_stack_ready(&state);sec_connect(&state,0);assert(!auth_requests);
    assert(sec_open_physical_window(&state,1));assert(inflight&&!state.window&&!auth_requests);
    complete(2);assert(inflight&&!state.window&&!auth_requests);complete(3);
    assert(active&&state.window&&!auth_requests);
}
static void paired(void){opened();event(10,0,0,4);assert(accepted&&state.enrolling);event(5,1,0,5);}
int main(void){
    for(unsigned i=0;i<4;i++){
        reset();level=(unsigned[]){4,7,5,8}[i];paired();
        assert(sec_level(&state,0)==level&&sec_role(&state,0)==SEC_NONE&&!sec_confirm_owner_physical(&state,6));
        assert(sec_request_owner_claim(&state,0,7)&&!state.owner_valid);
        assert(sec_confirm_owner_physical(&state,8)&&sec_role(&state,0)==SEC_OWNER&&!display_calls);
    }
    for(unsigned bad=0;bad<=9;bad++)if(bad!=4&&bad!=5&&bad!=7&&bad!=8){
        reset();level=bad;paired();assert(!state.window&&!state.auth_complete&&sec_role(&state,0)==SEC_NONE&&!sec_request_owner_claim(&state,0,6));
        unsigned count=auth_requests;sec_tick(&state,7);assert(auth_requests==count);
    }
    reset();opened();assert(!sec_request_owner_claim(&state,0,4)&&sec_level(&state,0)==0);
    event(5,1,0,5);assert(!state.auth_complete&&!auth_requests);event(10,0,0,6);
    assert(accepted&&state.auth_requested&&!auth_requests&&!sec_request_owner_claim(&state,0,7));
    reset();sec_stack_ready(&state);sec_connect(&state,0);event(10,0,0,1);assert(!accepted&&!state.window&&state.conn==0);
    for(unsigned unexpected=6;unexpected<=9;unexpected++){
        reset();opened();assert(event(unexpected,0,0,4));assert(!accepted&&!state.window&&!state.enrolling&&!display_calls&&state.conn==0);
        event(5,1,0,5);assert(!state.auth_complete&&!sec_request_owner_claim(&state,0,6));
    }
    reset();opened();uint32_t old=state.generation;assert(event_generation(10,0,0,old-1,4));assert(!replies&&!state.enrolling);
    event(10,0,0,5);event_generation(5,1,0,old-1,6);assert(!state.auth_complete);event(5,1,0,7);assert(state.auth_complete);
    reset();paired();assert(sec_request_owner_claim(&state,0,6));identity[0]=2;assert(!sec_confirm_owner_physical(&state,7)&&!state.owner_valid);
    reset();paired();assert(sec_request_owner_claim(&state,0,6));identity[0]=2;event(5,1,0,7);assert(!state.claim&&!sec_confirm_owner_physical(&state,8));
    reset();paired();assert(sec_request_owner_claim(&state,0,6));old=state.generation;sec_disconnect(&state);complete(7);sec_connect(&state,0);
    event_generation(5,1,0,old,8);assert(!state.claim&&!state.auth_complete&&!sec_confirm_owner_physical(&state,9));
    reset();opened();link[0]++;event(10,0,0,4);assert(!accepted&&!state.enrolling);
    reset();opened();event(10,0,0,4);link[0]++;event(5,1,0,5);assert(!state.auth_complete&&!sec_request_owner_claim(&state,0,6));
    reset();identity_ok=0;opened();event(10,0,0,4);assert(accepted);identity_ok=1;event(5,1,0,5);assert(sec_request_owner_claim(&state,0,6));
    reset();paired();assert(sec_request_owner_claim(&state,0,6));uint32_t until=state.until;sec_tick(&state,until);assert(!state.window&&!state.claim&&state.conn==0&&!sec_confirm_owner_physical(&state,until+1));
    complete(until+2);unsigned count=auth_requests;sec_tick(&state,until+3);assert(auth_requests==count);
    reset();opened();event(10,0,0,4);event(5,1,3,5);assert(!state.window&&!state.auth_complete&&state.conn==0);
    reset();memcpy(state.owner,identity,7);state.owner_valid=1;sec_stack_ready(&state);fail_auth=1;sec_connect(&state,0);
    assert(auth_requests==1&&!state.auth_requested&&state.conn==0);
    assert(sec_open_physical_window(&state,1));complete(2);complete(3);
    assert(auth_requests==2&&!state.window&&inflight&&state.conn==0);complete(4);sec_tick(&state,5);assert(auth_requests==2&&sec_role(&state,0)==SEC_NONE);
    for(unsigned host=0;host<2;host++){
        reset();if(host){memcpy(state.host,identity,7);state.host_valid=1;}else{memcpy(state.owner,identity,7);state.owner_valid=1;}
        sec_stack_ready(&state);sec_connect(&state,0);assert(auth_requests==1&&state.auth_requested);
        assert(sec_open_physical_window(&state,1));complete(2);complete(3);sec_tick(&state,4);assert(auth_requests==1);
        event(5,0,0,5);assert(!state.auth_complete);event(5,1,0,6);
        assert(auth_requests==1&&sec_role(&state,0)==(host?SEC_HOST:SEC_OWNER));
    }
    reset();memcpy(state.owner,identity,7);state.owner_valid=1;sec_stack_ready(&state);sec_connect(&state,0);
    event(5,1,3,1);assert(!state.auth_complete&&state.conn==0&&state.owner_valid&&inflight);complete(2);
    assert(sec_open_physical_window(&state,3));complete(4);complete(5);sec_tick(&state,6);assert(auth_requests==2);
    event(5,1,0,7);assert(sec_role(&state,0)==SEC_OWNER&&state.conn==0);
    reset();assert(!sec_open_physical_window(&state,0)&&!applies);boot_ok=0;sec_init(&state);sec_stack_ready(&state);assert(!state.stack_ready&&!sec_open_physical_window(&state,0));
    reset();paired();assert(sec_request_owner_claim(&state,0,6)&&sec_confirm_owner_physical(&state,7));complete(8);
    sec_disconnect(&state);complete(9);sec_connect(&state,0);assert(auth_requests==1&&!state.auth_complete&&!state.window);event(5,1,0,10);assert(sec_role(&state,0)==SEC_OWNER);
    assert(!sec_request_owner_claim(&state,0,11));
    for(unsigned i=0;i<2;i++){
        reset();level=i?7:4;paired();assert(sec_request_owner_claim(&state,0,6)&&sec_confirm_owner_physical(&state,7));complete(8);
        sec_disconnect(&state);complete(9);identity[0]=2;link[0]=3;sec_connect(&state,0);
        assert(sec_open_physical_window(&state,10));complete(11);complete(12);assert(event(10,0,0,13)&&accepted);event(5,1,0,14);
        assert(sec_role(&state,0)==SEC_HOST&&!sec_request_owner_claim(&state,0,15)&&state.owner[0]==1&&state.host[0]==2);
    }
    reset();state.generation=UINT32_MAX;sec_stack_ready(&state);sec_connect(&state,0);assert(state.conn==255&&!auth_requests&&!state.link_valid);
    assert(!display_calls);
    printf("No-display policy PASS: encrypted4/5/7/8, physical identity/generation claim, Android-initiated Just Works, known-peer-only explicit encryption, stale/failure/expiry checks, no display or forced disconnect; state=%zu bytes\n",sizeof(state));
}
