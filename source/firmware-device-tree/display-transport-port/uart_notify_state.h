#ifndef PWNRING_UART_NOTIFY_STATE_H
#define PWNRING_UART_NOTIFY_STATE_H
#include <stdint.h>
struct pwn_uart_notify_state {
    uint32_t epoch;
    uint8_t conn,service,enabled,reserved;
};
/* Caller serializes the supplied snapshot; this API never invents a source token. */
struct pwn_uart_notify_state *pwn_uart_notify_state_port(void);
int pwn_uart_notify_update(struct pwn_uart_notify_state *,uint32_t source_token,
    uint32_t current_token,unsigned source_conn,unsigned source_service,
    unsigned index,unsigned bits,unsigned current_conn,unsigned current_service);
int pwn_uart_notify_ready(const struct pwn_uart_notify_state *,uint32_t current_token,
    unsigned current_conn,unsigned current_service);
#endif
