/* Independent source-only ordering witness; no production backend is supplied. */
#include "placement_bridge.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
static struct orbit_runtime state;
static struct runtime_anchor anchor;
static struct pwn_placement_bridge store;
static unsigned calls;
static int accept=1;
struct runtime_anchor *runtime_anchor_port(void){return &anchor;}
struct orbit_runtime *orbit_runtime_state(void){return &state;}
struct pwn_placement_bridge *pwn_placement_host_storage(void){return &store;}
uint32_t runtime_current_epoch(void){return 1;}
unsigned runtime_connection(void){return 3;}
int orbit_runtime_owner(unsigned connection){return connection==3;}
int runtime_placement_model(uint32_t epoch,uint8_t frame[16],uint32_t *generation){
    assert(epoch==1);memset(frame,0,16);frame[0]=3;*generation=1;return 1;
}
int runtime_placement_submit(uint32_t epoch,uint32_t generation,const uint8_t frame[16]){
    assert(epoch==1&&generation==1&&frame);calls++;return accept;
}
int main(void){
    state.operational=1;state.epoch=1;
    uint8_t request[16]={0};request[5]=PLACEMENT_SHOW;request[6]=1;request[10]=100;
    assert(pwn_placement_request(&state,request,1)==0&&calls==1);
    request[5]=PLACEMENT_RESTORE;request[10]=0;accept=0;
    assert(pwn_placement_request(&state,request,2)==5&&calls==2);
    /* The staged core unconditionally calls this after the command body. */
    pwn_placement_poll(&state,2,0);assert(calls==3);
    /* A cached duplicate skips the request body, but runs the same postlude. */
    pwn_placement_poll(&state,2,0);assert(calls==4);
    puts("WITNESS:failed RESTORE attempts1 initially,2 after same-command postlude,3 after cached-command postlude");
    return 0;
}
