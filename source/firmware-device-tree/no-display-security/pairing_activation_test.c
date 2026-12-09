#include "pairing_activation.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
static struct pair_activation state;
static int cached,active,auto_request,submissions,inflight,configured;
static int fail_config,fail_apply,synchronous,reentrant;
static uint32_t ticket;
static const struct pair_ports api;
static int configure(int enabled) {
    assert(!inflight);
    configured++; auto_request=0; cached=enabled;
    return !fail_config;
}
static enum pair_result apply(uint32_t token) {
    assert(!inflight && token); submissions++; ticket=token;
    if(fail_apply)return PAIR_FAILED;
    if(synchronous) {
        active=cached;
        if(reentrant)pair_complete(&state,&api,token,1,10);
        return PAIR_APPLIED;
    }
    inflight=1;return PAIR_PENDING;
}
static const struct pair_ports api={configure,apply};
static void reset(void) {
    memset(&state,0,sizeof(state));pair_init(&state);
    cached=active=0;auto_request=1;submissions=inflight=configured=0;
    fail_config=fail_apply=synchronous=reentrant=0;
    assert(!pair_is_open(&state) && !configured && !submissions);
}
static void complete(int success,uint32_t now) {
    assert(inflight);inflight=0;
    uint32_t done=ticket;
    if(success)active=cached;
    pair_complete(&state,&api,done,success,now);
}
int main(void) {
    reset();assert(pair_request(&state,&api,1,100));
    assert(!pair_is_open(&state) && !auto_request && submissions==1 && !cached);
    uint32_t close=ticket;complete(1,200);
    assert(!pair_is_open(&state) && !active && submissions==2 && cached);
    pair_complete(&state,&api,close,1,250);assert(inflight && !pair_is_open(&state));
    complete(1,300);assert(pair_is_open(&state) && active);
    unsigned before=submissions;pair_tick(&state,&api,60299);assert(submissions==(int)before);
    pair_tick(&state,&api,60300);assert(!pair_is_open(&state) && inflight && !cached);
    complete(1,60301);assert(!active && state.phase==PAIR_CLOSED);
    reset();assert(pair_request(&state,&api,1,0));assert(!pair_request(&state,&api,1,1));
    assert(pair_request(&state,&api,0,2));complete(1,3);
    assert(!inflight && submissions==1 && !pair_is_open(&state));
    reset();assert(pair_request(&state,&api,1,0));complete(1,1);
    assert(pair_request(&state,&api,0,2));assert(inflight);
    complete(1,3);assert(!pair_is_open(&state) && inflight && !cached);
    complete(1,4);assert(!active && !state.desired);
    reset();assert(pair_request(&state,&api,1,0));pair_tick(&state,&api,5000);
    assert(state.fault && inflight && submissions==1 && !pair_is_open(&state));
    complete(1,5001);assert(!inflight && submissions==1 && state.phase==PAIR_FAULT);
    reset();assert(pair_request(&state,&api,1,0));complete(1,1);
    pair_tick(&state,&api,5001);assert(state.fault && inflight);
    complete(1,5002);assert(inflight && !pair_is_open(&state));complete(1,5003);assert(!active);
    reset();fail_config=1;assert(!pair_request(&state,&api,1,0));assert(!submissions && state.fault);
    reset();fail_apply=1;assert(!pair_request(&state,&api,1,0));assert(submissions==1 && state.fault);
    reset();assert(pair_request(&state,&api,1,0));complete(0,1);assert(!inflight && state.fault);
    reset();assert(pair_request(&state,&api,1,0));complete(1,1);complete(0,2);
    assert(inflight && state.fault);complete(1,3);assert(!active && !pair_is_open(&state));
    reset();synchronous=1;assert(pair_request(&state,&api,1,0));assert(pair_is_open(&state) && submissions==2);
    assert(pair_request(&state,&api,0,1));assert(!active && !pair_is_open(&state));
    reset();synchronous=reentrant=1;assert(pair_request(&state,&api,1,0));
    assert(pair_is_open(&state) && submissions==2);
    reset();state.token=UINT32_MAX;assert(!pair_request(&state,&api,1,0));assert(!configured);
    reset();assert(!pair_request(&state,&api,2,0));assert(!configured);
    reset();assert(pair_request(&state,&api,1,UINT32_MAX-100));complete(1,UINT32_MAX-99);
    complete(1,UINT32_MAX-98);assert(pair_is_open(&state));
    pair_tick(&state,&api,59900);assert(pair_is_open(&state));
    pair_tick(&state,&api,59901);assert(!pair_is_open(&state) && inflight);
    complete(1,59902);assert(!active);
    printf("PASS: delayed/synchronous activation, close-before-open, cancellation, expiry, stale callbacks, failures, timeout and wrap; state=%zu bytes\n",sizeof(state));
}
