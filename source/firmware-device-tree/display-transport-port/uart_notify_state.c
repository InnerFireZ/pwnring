#include "uart_notify_state.h"
#include "private_store.h"
#ifndef PWNRING_SELECT_STOCK17_GATT_ABI
#error Current R11C_1304 storage qualification required
#endif
_Static_assert(sizeof(struct pwn_uart_notify_state)==8,"Reserved UART metadata size");
struct pwn_uart_notify_state *pwn_uart_notify_state_port(void){
    struct pwn_private_store *store=runtime_private_store_port();
    return store&&!((uintptr_t)store&3)&&store->ready==0x50575231u
        ?(struct pwn_uart_notify_state *)(uintptr_t)0x20ead4:0;
}
int pwn_uart_notify_update(struct pwn_uart_notify_state *s,uint32_t source,uint32_t current,
    unsigned conn,unsigned service,unsigned index,unsigned bits,unsigned active_conn,unsigned active_service){
    if(!s||!current||source!=current||active_conn>=255||active_service>=255||
       conn!=active_conn||service!=active_service||index!=5)return 0;
    *s=(struct pwn_uart_notify_state){current,(uint8_t)conn,(uint8_t)service,(uint8_t)(bits==1),0};return 1;
}
int pwn_uart_notify_ready(const struct pwn_uart_notify_state *s,uint32_t current,unsigned conn,unsigned service){
    return s&&current&&conn<255&&service<255&&s->epoch==current&&s->conn==conn&&
        s->service==service&&s->enabled==1&&!s->reserved;
}
