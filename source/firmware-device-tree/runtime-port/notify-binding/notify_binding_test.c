#include "notify_binding.h"
#include "../private_store.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
static struct pwn_private_store pool;
static struct pwn_uart_notify_state state;
static uint32_t epoch=7,primask;
static unsigned conn=0,service=3,link=2,calls,epoch_reads,flip_epoch,flip_conn;
static int provider=1,thread_context=1,accept=1,unaligned;
static uint8_t copied[16];
struct pwn_private_store *runtime_private_store_port(void){return provider?&pool:0;}
struct pwn_uart_notify_state *pwn_reserved_uart_notify_state_port(void);
struct pwn_uart_notify_state *pwn_uart_notify_state_port(void){
    return pwn_reserved_uart_notify_state_port()?
        (struct pwn_uart_notify_state *)((uintptr_t)&state+(unsigned)unaligned):0;
}
unsigned pwn_stock17_uart_service(void){return service;}
int pwn_uart_notify_thread_context(void){return thread_context;}
uint32_t runtime_current_epoch(void){epoch_reads++;if(flip_epoch&&epoch_reads==2)epoch++;return epoch;}
unsigned runtime_connection(void){if(flip_conn&&epoch_reads==2)conn++;return conn;}
unsigned runtime_link(void){return link;}
uint32_t runtime_irq_lock(void){uint32_t old=primask;primask=1;return old;}
void runtime_irq_unlock(uint32_t old){primask=old;}
uint8_t runtime_server_send(uint8_t c,uint8_t s,uint16_t index,const uint8_t *p,uint16_t n,uint32_t type){
    assert(!primask&&thread_context&&c==conn&&s==service&&index==4&&n==16&&type==1);
    calls++;memcpy(copied,p,16);return (uint8_t)accept;
}
static void reset(void){
    memset(&pool,0,sizeof(pool));memset(&state,0,sizeof(state));pool.ready=0x50575231u;
    epoch=7;primask=0;conn=0;service=3;link=2;calls=0;epoch_reads=0;
    flip_epoch=flip_conn=0;provider=thread_context=accept=1;unaligned=0;
}
static void enable(void){assert(pwn_uart_notify_observe(epoch,conn,service,5,1));epoch_reads=0;}
int main(void){
    uint8_t packet[16];for(unsigned i=0;i<16;i++)packet[i]=(uint8_t)(i+1);
    reset();assert(!pwn_uart_notify_try(packet)&&!calls);enable();
    assert(!pool.allocated&&!pool.anchor.cookie&&!pool.anchor.state);
    assert(pwn_uart_notify_try(packet)&&calls==1&&!memcmp(copied,packet,16));
    memset(packet,0,16);assert(copied[0]==1&&copied[15]==16);
    accept=0;assert(!pwn_uart_notify_try(packet)&&calls==2);
    accept=2;assert(!pwn_uart_notify_try(packet)&&calls==3);
    accept=1;runtime_notify(packet);assert(calls==4);
    assert(!pwn_uart_notify_try(0)&&calls==4);
    reset();enable();struct pwn_uart_notify_state before=state;
    assert(!pwn_uart_notify_observe(6,0,3,5,1)&&!memcmp(&state,&before,8));
    assert(!pwn_uart_notify_observe(7,1,3,5,1)&&!memcmp(&state,&before,8));
    assert(!pwn_uart_notify_observe(7,0,4,5,1)&&!memcmp(&state,&before,8));
    assert(!pwn_uart_notify_observe(7,0,3,4,1)&&!memcmp(&state,&before,8));
    for(unsigned bits=0;bits<4;bits++){
        assert(pwn_uart_notify_observe(7,0,3,5,bits));assert(pwn_uart_notify_try(packet)==(bits==1));
    }
    reset();enable();epoch=8;assert(!pwn_uart_notify_try(packet)&&!calls);
    conn=1;service=4;enable();before=state;
    assert(!pwn_uart_notify_observe(7,0,3,5,0)&&!memcmp(&state,&before,8));
    assert(pwn_uart_notify_try(packet)&&calls==1);
    reset();enable();state.reserved=1;assert(!pwn_uart_notify_try(packet)&&!calls);
    reset();enable();state.enabled=2;assert(!pwn_uart_notify_try(packet)&&!calls);
    reset();enable();state.conn=1;assert(!pwn_uart_notify_try(packet)&&!calls);
    reset();enable();state.service=4;assert(!pwn_uart_notify_try(packet)&&!calls);
    reset();enable();epoch=0;assert(!pwn_uart_notify_try(packet)&&!calls);
    for(unsigned bad=255;bad<=256;bad++){
        reset();enable();conn=bad;assert(!pwn_uart_notify_try(packet)&&!calls);
        reset();enable();service=bad;assert(!pwn_uart_notify_try(packet)&&!calls);
    }
    for(unsigned bad=0;bad<4;bad++)if(bad!=2){
        reset();enable();link=bad;assert(!pwn_uart_notify_try(packet)&&!calls);
        before=state;assert(!pwn_uart_notify_observe(7,0,3,5,0)&&!memcmp(&state,&before,8));
    }
    reset();enable();provider=0;assert(!pwn_uart_notify_try(packet)&&!calls);
    reset();enable();pool.ready=0;assert(!pwn_uart_notify_try(packet)&&!calls);
    reset();enable();unaligned=1;assert(!pwn_uart_notify_try(packet)&&!calls);
    before=state;assert(!pwn_uart_notify_observe(7,0,3,5,0)&&!memcmp(&state,&before,8));
    reset();enable();thread_context=0;before=state;
    assert(!pwn_uart_notify_try(packet)&&!calls&&!pwn_uart_notify_observe(7,0,3,5,0)&&!memcmp(&state,&before,8));
    reset();enable();primask=1;before=state;
    assert(!pwn_uart_notify_try(packet)&&!calls&&primask==1);
    assert(!pwn_uart_notify_observe(7,0,3,5,0)&&!memcmp(&state,&before,8)&&primask==1);
    reset();enable();flip_epoch=1;assert(!pwn_uart_notify_try(packet)&&!calls);
    reset();enable();flip_conn=1;assert(!pwn_uart_notify_try(packet)&&!calls);
    puts("Notify provider PASS: real send routing,allocation-independent metadata,origin/subscription guards,stale preservation,rejection/no retry,context/IRQ refusal,rechecks");
}
