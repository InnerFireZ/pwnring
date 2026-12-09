#include "uart_notify_state.h"
#include "private_store.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
static struct pwn_private_store pool;
static struct pwn_private_store *provider;
struct pwn_private_store *runtime_private_store_port(void){return provider;}
int main(void){
    struct {uint32_t before;struct pwn_uart_notify_state s;uint32_t after;} region={0x12345678,{0},0x87654321};
    struct pwn_uart_notify_state *s=&region.s;
    assert(!pwn_uart_notify_state_port());provider=&pool;assert(!pwn_uart_notify_state_port());
    pool.ready=0x50575231u;
    assert(!pool.allocated&&!pool.anchor.state);
    assert((uintptr_t)pwn_uart_notify_state_port()==0x20ead4);
    assert(!pwn_uart_notify_ready(s,7,0,3));
    assert(pwn_uart_notify_update(s,7,7,0,3,5,1,0,3)&&pwn_uart_notify_ready(s,7,0,3));
    assert(!pwn_uart_notify_ready(s,8,0,3)&&!pwn_uart_notify_ready(s,7,1,3));
    assert(!pwn_uart_notify_ready(s,7,0,4)&&!pwn_uart_notify_ready(s,0,0,3));
    assert(!pwn_uart_notify_ready(s,7,255,3)&&!pwn_uart_notify_ready(s,7,0,255));
    struct pwn_uart_notify_state newer=*s;
    assert(!pwn_uart_notify_update(s,6,7,0,3,5,1,0,3)&&!memcmp(s,&newer,sizeof(newer)));
    assert(!pwn_uart_notify_update(s,7,7,1,3,5,1,0,3)&&!memcmp(s,&newer,sizeof(newer)));
    assert(!pwn_uart_notify_update(s,7,7,0,4,5,1,0,3)&&!memcmp(s,&newer,sizeof(newer)));
    assert(!pwn_uart_notify_update(s,7,7,0,3,4,1,0,3)&&!memcmp(s,&newer,sizeof(newer)));
    assert(!pwn_uart_notify_update(s,0,0,0,3,5,1,0,3)&&!memcmp(s,&newer,sizeof(newer)));
    assert(!pwn_uart_notify_update(s,7,7,0,3,5,1,255,3)&&!memcmp(s,&newer,sizeof(newer)));
    assert(!pwn_uart_notify_update(s,7,7,0,3,5,1,0,255)&&!memcmp(s,&newer,sizeof(newer)));
    assert(!pwn_uart_notify_update(0,7,7,0,3,5,1,0,3)&&!pwn_uart_notify_ready(0,7,0,3));
    assert(pwn_uart_notify_update(s,7,7,0,3,5,0,0,3)&&!pwn_uart_notify_ready(s,7,0,3));
    assert(pwn_uart_notify_update(s,7,7,0,3,5,1,0,3)&&pwn_uart_notify_ready(s,7,0,3));
    assert(pwn_uart_notify_update(s,7,7,0,3,5,2,0,3)&&!pwn_uart_notify_ready(s,7,0,3));
    assert(pwn_uart_notify_update(s,7,7,0,3,5,3,0,3)&&!pwn_uart_notify_ready(s,7,0,3));
    assert(pwn_uart_notify_update(s,8,8,1,4,5,1,1,4)&&pwn_uart_notify_ready(s,8,1,4));
    assert(!pwn_uart_notify_update(s,7,8,0,3,5,0,1,4)&&pwn_uart_notify_ready(s,8,1,4));
    assert(region.before==0x12345678&&region.after==0x87654321);
    puts("UART metadata PASS: explicit supplied-token snapshot, subscription controls, newer-state preservation, provider readiness independent of keyboard allocation,8-byte bounds");
}
