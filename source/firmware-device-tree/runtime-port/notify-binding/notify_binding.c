/* Source implementation only until the qualified metadata producer is installed. */
#include "notify_binding.h"
#include "../platform.h"
#ifndef PWNRING_SELECT_STOCK17_GATT_ABI
#error Select only with the copied-send and supplied-origin metadata contracts
#endif
struct notify_snapshot {uint32_t epoch;unsigned conn,service;};
static int snapshot(struct notify_snapshot *out){
    uint32_t mask=runtime_irq_lock();
    struct pwn_uart_notify_state *state=pwn_uart_notify_state_port();
    uint32_t epoch=runtime_current_epoch();
    unsigned conn=runtime_connection(),service=pwn_stock17_uart_service();
    int valid=!mask&&state&&!((uintptr_t)state&3)&&runtime_link()==2&&
        pwn_uart_notify_ready(state,epoch,conn,service);
    if(valid)*out=(struct notify_snapshot){epoch,conn,service};
    runtime_irq_unlock(mask);return valid;
}
int pwn_uart_notify_observe(uint32_t source,unsigned conn,unsigned service,unsigned index,unsigned bits){
    if(!pwn_uart_notify_thread_context())return 0;
    uint32_t mask=runtime_irq_lock();
    struct pwn_uart_notify_state *state=pwn_uart_notify_state_port();
    uint32_t current=runtime_current_epoch();
    unsigned active_conn=runtime_connection(),active_service=pwn_stock17_uart_service();
    int valid=!mask&&state&&!((uintptr_t)state&3)&&runtime_link()==2&&
        pwn_uart_notify_update(state,source,current,conn,service,index,bits,active_conn,active_service);
    runtime_irq_unlock(mask);return valid;
}
int pwn_uart_notify_try(const uint8_t packet[16]){
    struct notify_snapshot current;
    if(!packet||!pwn_uart_notify_thread_context()||!snapshot(&current))return 0;
    /* APP serialization must keep ownership/subscription stable through native
     * copy. This defensive recheck after restoring IRQs is not that proof. */
    if(current.epoch!=runtime_current_epoch()||current.conn!=runtime_connection()||
       current.service!=pwn_stock17_uart_service()||runtime_link()!=2)return 0;
    return runtime_server_send((uint8_t)current.conn,(uint8_t)current.service,4,packet,16,1)==1;
}
void runtime_notify(const uint8_t packet[16]){(void)pwn_uart_notify_try(packet);}
