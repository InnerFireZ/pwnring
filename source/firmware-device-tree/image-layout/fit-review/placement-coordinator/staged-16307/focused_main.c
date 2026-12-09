#include "focused_fixture_prefix.h"
int main(void){
    /* Real command producer -> queue/cache -> dispatch postlude -> tick. */
    setup();placement(PLACEMENT_SHOW,1,5000,0);PCHECK(submit_calls==1);
    submit_result=0;placement(PLACEMENT_RESTORE,1,0,5);
    PCHECK(submit_calls==2&&placement_store.restore_attempted_session==1);
    send_placement(5);PCHECK(submit_calls==2);
    step(20);pwn_placement_preempt(&allocation);PCHECK(submit_calls==2);
    make_placement(PLACEMENT_RESTORE,1,0,1);placement_packet[12]=1;
    placement_packet[15]=checksum(placement_packet);send_placement(2);PCHECK(submit_calls==2);
    placement(PLACEMENT_RESTORE,2,0,0);PCHECK(submit_calls==2);
    placement(PLACEMENT_SHOW,1,5000,2);PCHECK(submit_calls==2);
    placement(PLACEMENT_RESTORE,1,0,5);PCHECK(submit_calls==3);
    send_placement(5);step(20);PCHECK(submit_calls==3);
    normal_model[2]=0x6f;submit_result=1;
    placement(PLACEMENT_RESTORE,1,0,0);PCHECK(submit_calls==4&&!memcmp(submitted_frame,normal_model,16));
    send_placement(0);step(20);PCHECK(submit_calls==4);
    /* A new lease gets one cleanup attempt; expiry cannot retry on ticks. */
    placement(PLACEMENT_SHOW,3,100,0);PCHECK(submit_calls==5);
    submit_result=0;step(101);PCHECK(submit_calls==6&&placement_store.restore_attempted_session==3);
    step(20);PCHECK(submit_calls==6);
    generation++;step(20);PCHECK(submit_calls==6&&placement_store.lease.phase==PLACEMENT_INACTIVE);
    submit_result=1;placement(PLACEMENT_SHOW,4,100,0);PCHECK(submit_calls==7);
    submit_result=0;pwn_placement_preempt(&allocation);
    PCHECK(submit_calls==8&&placement_store.restore_attempted_session==4);
    step(20);PCHECK(submit_calls==8);
    /* Source epoch cleanup invalidates old work and clears the per-epoch stamp. */
    uint32_t old_epoch=latest;unsigned attempts=submit_calls;
    disconnected();PCHECK(submit_calls==attempts&&placement_store.lease.phase==PLACEMENT_INACTIVE);
    PCHECK(placement_store.lease.epoch==runtime_current_epoch()&&!placement_store.restore_attempted_session);
    make_placement(PLACEMENT_RESTORE,4,0,1);unsigned models=model_calls,count=notices;
    producer=1;PCHECK(qring_command_produce(placement_packet,conn,old_epoch,peer));producer=0;drain();
    PCHECK(submit_calls==attempts&&model_calls==models&&notices==count);
    printf("Independent focused placement PASS:%u checks; command/cache/postlude/tick retry latch and generation/epoch cleanup; host models only\n",placement_checks);
    return 0;
}
