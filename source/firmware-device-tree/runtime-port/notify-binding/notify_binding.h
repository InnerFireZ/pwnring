#ifndef PWNRING_NOTIFY_BINDING_H
#define PWNRING_NOTIFY_BINDING_H
#include <stdint.h>
#include "../../display-transport-port/uart_notify_state.h"
/* APP-serialized caller. Source epoch is captured at production, never invented
 * from a late native four-argument CCCD callback. No callback is installed here. */
int pwn_uart_notify_observe(uint32_t source_epoch,unsigned source_conn,
    unsigned source_service,unsigned index,unsigned bits);
/* Immediate copied submission only; zero means refused/rejected. No retry. */
int pwn_uart_notify_try(const uint8_t packet[16]);
unsigned pwn_stock17_uart_service(void);
int pwn_uart_notify_thread_context(void);
#endif
