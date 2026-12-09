/* Existing runtime regression harness/guards, with declared peripheral models. */
#define main original_runtime_regressions
#define runtime_stock_single fixture_stock_single
#define runtime_stock_hold fixture_stock_hold
#define runtime_display fixture_display
#include "/home/bako/ring/analysis/r11c-1304-stock/runtime-port/runtime_test.c"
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
