/* Existing runtime regression harness/guards, with declared peripheral models. */
#define main original_runtime_regressions
#define runtime_stock_single fixture_stock_single
#define runtime_stock_hold fixture_stock_hold
#define runtime_display fixture_display
#include "../../runtime_test.c"
#undef main
#undef runtime_stock_single
#undef runtime_stock_hold
#undef runtime_display
#include "placement_bridge.h"
#ifdef PWNRING_PLACEMENT_M0_FOCUSED
#define placement_store (*(struct pwn_placement_bridge *)(uintptr_t)0x20eb38)
#else
static struct pwn_placement_bridge placement_store;
#endif
static unsigned placement_checks,model_calls,submit_calls,generation;
static int fixture_ready,model_known,submit_result;
static uint8_t normal_model[16],submitted_frame[16],placement_packet[16];
#define PCHECK(x) do{assert(x);placement_checks++;}while(0)
struct pwn_placement_bridge *pwn_placement_host_storage(void){assert(!producer);return fixture_ready?&placement_store:0;}
int runtime_placement_model(uint32_t epoch,uint8_t frame[16],uint32_t *out_generation){
    assert(!producer&&epoch==runtime_current_epoch());model_calls++;
    if(model_known){memcpy(frame,normal_model,16);*out_generation=generation;}
    return model_known;
}
int runtime_placement_submit(uint32_t epoch,uint32_t gen,const uint8_t frame[16]){
    assert(!producer&&epoch==runtime_current_epoch()&&gen==generation&&model_known);
    submit_calls++;memcpy(submitted_frame,frame,16);return submit_result;
}
void runtime_stock_single(unsigned cause){
    if(fixture_ready)PCHECK(!placement_store.lease.normal_valid&&placement_store.lease.phase==PLACEMENT_INACTIVE);
    model_known=0;fixture_stock_single(cause);
}
void runtime_stock_hold(unsigned cause,short first,short second){model_known=0;fixture_stock_hold(cause,first,second);}
void runtime_display(const uint8_t *frame,unsigned length){model_known=0;fixture_display(frame,length);}
static void setup(void){
    fixture_ready=model_known=0;memset(&placement_store,0,sizeof(placement_store));reset();initialize();claim();
    fixture_ready=model_known=submit_result=1;generation=1;model_calls=submit_calls=0;
    memset(normal_model,0,16);normal_model[0]=3;normal_model[1]=1;normal_model[2]=0x5b;normal_model[7]=0x32;normal_model[8]=3;normal_model[9]=21;
}
static void make_placement(unsigned verb,uint32_t session,unsigned lease,int new_token){
    memset(placement_packet,0,16);placement_packet[0]=0x72;placement_packet[1]=0xf3;placement_packet[2]=9;
    if(new_token)token++;placement_packet[3]=(uint8_t)token;placement_packet[4]=(uint8_t)(token>>8);placement_packet[5]=(uint8_t)verb;
    for(unsigned i=0;i<4;i++)placement_packet[6+i]=(uint8_t)(session>>(8*i));
    placement_packet[10]=(uint8_t)lease;placement_packet[11]=(uint8_t)(lease>>8);placement_packet[15]=checksum(placement_packet);
}
static void send_placement(unsigned expected){
    unsigned count=notices;producer=1;PCHECK(!pwn_uart_write((uint8_t)conn,1,2,0,16,placement_packet,NULL,latest,peer));producer=0;
    PCHECK(notices==count);drain();PCHECK(notices==count+1&&ack[5]==expected);
    PCHECK(ack[2]==9&&ack[3]==placement_packet[3]&&ack[4]==placement_packet[4]&&!ack[12]&&!ack[13]&&!ack[14]&&ack[15]==checksum(ack));
}
static void placement(unsigned verb,uint32_t id,unsigned lease,unsigned result){make_placement(verb,id,lease,1);send_placement(result);}
int main(void){
#ifndef PWNRING_PLACEMENT_M0_FOCUSED
    original_runtime_regressions();
#endif
    setup();placement(1,1,5000,0);PCHECK(submit_calls==1&&placement_store.lease.phase==PLACEMENT_SHOW_SUBMITTED);
    PCHECK(submitted_frame[3]==6&&submitted_frame[4]==0x4f&&submitted_frame[5]==0x4f&&submitted_frame[6]==7);
    uint32_t until=placement_store.lease.deadline;send_placement(0);PCHECK(submit_calls==1&&placement_store.lease.deadline==until);
    step(100);placement(1,1,5000,0);PCHECK(submit_calls==1&&placement_store.lease.deadline>until);
    normal_model[2]=0x77;placement(2,1,0,0);PCHECK(submit_calls==2&&!memcmp(submitted_frame,normal_model,16));
    placement(2,1,0,0);PCHECK(submit_calls==2);placement(1,1,5000,2);PCHECK(submit_calls==2);
    placement(2,2,0,0);placement(1,2,5000,2);placement(1,3,5000,0);placement(2,1,0,2);PCHECK(placement_store.lease.session==3&&placement_store.lease.phase==PLACEMENT_SHOW_SUBMITTED);

    setup();model_known=0;placement(1,1,5000,3);PCHECK(!submit_calls&&!placement_store.lease.normal_valid);
    setup();submit_result=0;placement(1,1,5000,5);PCHECK(submit_calls==1&&placement_store.lease.phase==PLACEMENT_SHOW_PENDING);
    step(20);PCHECK(submit_calls==1);send_placement(5);PCHECK(submit_calls==1);
    submit_result=1;placement(1,1,5000,0);PCHECK(submit_calls==2&&placement_store.lease.phase==PLACEMENT_SHOW_SUBMITTED);
    /* Review witness: failed RESTORE cannot retry through any postlude/cache/tick. */
    setup();placement(1,1,5000,0);submit_result=0;placement(2,1,0,5);
    PCHECK(submit_calls==2&&placement_store.lease.phase==PLACEMENT_RESTORE_PENDING&&placement_store.restore_attempted_session==1);
    send_placement(5);PCHECK(submit_calls==2);step(20);PCHECK(submit_calls==2);
    pwn_placement_preempt(&allocation);PCHECK(submit_calls==2);
    make_placement(2,1,0,1);placement_packet[12]=1;placement_packet[15]=checksum(placement_packet);send_placement(2);PCHECK(submit_calls==2);
    placement(1,1,5000,2);PCHECK(submit_calls==2);
    placement(2,2,0,0);PCHECK(submit_calls==2&&placement_store.lease.phase==PLACEMENT_RESTORE_PENDING);
    placement(2,1,0,5);PCHECK(submit_calls==3);send_placement(5);PCHECK(submit_calls==3);step(20);PCHECK(submit_calls==3);
    normal_model[2]=0x6f;submit_result=1;placement(2,1,0,0);PCHECK(submit_calls==4&&!memcmp(submitted_frame,normal_model,16));
    send_placement(0);PCHECK(submit_calls==4);
    placement(1,3,100,0);PCHECK(submit_calls==5);submit_result=0;step(101);
    PCHECK(submit_calls==6&&placement_store.lease.phase==PLACEMENT_RESTORE_PENDING&&placement_store.restore_attempted_session==3);
    step(20);PCHECK(submit_calls==6);
    setup();placement(1,1,5000,0);submit_result=0;pwn_placement_preempt(&allocation);
    PCHECK(submit_calls==2&&placement_store.restore_attempted_session==1);
    pwn_placement_preempt(&allocation);step(20);PCHECK(submit_calls==2);
    setup();placement(1,1,5000,0);allocation.upload.active=1;step(20);
    PCHECK(submit_calls==1&&!placement_store.restore_attempted_session);
    allocation.upload.active=0;submit_result=0;step(20);
    PCHECK(submit_calls==2&&placement_store.restore_attempted_session==1);step(20);PCHECK(submit_calls==2);
    setup();placement(1,1,100,0);step(101);PCHECK(submit_calls==2&&!memcmp(submitted_frame,normal_model,16));placement(1,1,5000,2);
    setup();placement(1,1,5000,0);generation++;normal_model[2]=0x6f;step(20);
    PCHECK(submit_calls==1&&placement_store.lease.phase==PLACEMENT_INACTIVE);placement(1,1,5000,2);placement(1,2,5000,0);

    setup();allocation.upload.active=1;placement(1,1,5000,3);PCHECK(!submit_calls);allocation.upload.active=0;
    allocation.hid.mode=1;placement(1,2,5000,3);PCHECK(!submit_calls);allocation.hid.mode=0;
    setup();allocation.security.owner_valid=0;placement(1,1,5000,4);PCHECK(!submit_calls);
    setup();make_placement(1,1,5000,1);placement_packet[12]=1;placement_packet[15]=checksum(placement_packet);send_placement(2);PCHECK(!submit_calls);
    setup();placement(1,1,5000,0);make_placement(1,2,5000,0);send_placement(2);PCHECK(submit_calls==1);
    setup();make_placement(1,1,5000,1);placement_packet[15]^=1;unsigned count=notices;producer=1;
    PCHECK(pwn_uart_write((uint8_t)conn,1,2,0,16,placement_packet,NULL,latest,peer)==0x40d);producer=0;drain();PCHECK(notices==count&&!submit_calls);
    setup();make_placement(1,1,5000,1);uint8_t wrong_peer[7];memcpy(wrong_peer,peer,7);wrong_peer[0]^=1;count=notices;
    producer=1;PCHECK(qring_command_produce(placement_packet,conn,latest,wrong_peer));producer=0;drain();PCHECK(notices==count&&!submit_calls);
    setup();make_placement(1,1,5000,1);count=notices;producer=1;PCHECK(qring_command_produce(placement_packet,conn,latest-1,peer));producer=0;drain();PCHECK(notices==count&&!submit_calls);

    setup();placement(1,1,5000,0);request(1,43,0,1);PCHECK(!ack[5]&&allocation.upload.active&&submit_calls==2&&placement_store.lease.phase==PLACEMENT_RESTORE_SUBMITTED);
    setup();placement(1,1,5000,0);request(5,0,0,0);PCHECK(!ack[5]&&placement_store.lease.phase!=PLACEMENT_SHOW_SUBMITTED);
    setup();placement(1,1,5000,0);producer=1;runtime_mark_queue_fault();producer=0;
#ifdef RUNTIME_WITH_QUEUE
    drain();
#else
    step(20);
#endif
    PCHECK(placement_store.lease.phase!=PLACEMENT_SHOW_SUBMITTED);
    setup();placement(1,1,5000,0);physical(0);PCHECK(!placement_store.lease.normal_valid&&placement_store.lease.phase==PLACEMENT_INACTIVE);placement(1,2,5000,3);
    setup();placement(1,1,5000,0);allocation.security.owner_valid=0;step(20);PCHECK(placement_store.lease.phase!=PLACEMENT_SHOW_SUBMITTED);

    setup();memset(&placement_store,0xa5,sizeof(placement_store));struct pwn_placement_bridge before=placement_store;allocation.operational=0;
    make_placement(1,1,5000,1);PCHECK(pwn_placement_request(&allocation,placement_packet,0)==5&&!memcmp(&before,&placement_store,sizeof(before)));allocation.operational=1;
#ifdef RUNTIME_WITH_PRIVATE
    uint32_t saved_ready=private_pool.ready;private_pool.ready=0;
    PCHECK(pwn_placement_request(&allocation,placement_packet,0)==5&&!memcmp(&before,&placement_store,sizeof(before)));private_pool.ready=saved_ready;
#else
    uint32_t saved_cookie=area.anchor.cookie;area.anchor.cookie=0;
    PCHECK(pwn_placement_request(&allocation,placement_packet,0)==5&&!memcmp(&before,&placement_store,sizeof(before)));area.anchor.cookie=saved_cookie;
#endif
    struct orbit_runtime impostor=allocation;PCHECK(pwn_placement_request(&impostor,placement_packet,0)==5&&!memcmp(&before,&placement_store,sizeof(before)));
    printf("Staged placement PASS:%u checks; real core/owner/cache/queue guards; model+submit explicitly modeled\n",placement_checks);
    return 0;
}
