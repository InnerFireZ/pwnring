/* Qualified UART registration82d806/direct sender82defc service byte. */
#include "notify_binding.h"
#ifndef PWNRING_SELECT_STOCK17_GATT_ABI
#error Current R11C_1304 stock17 selector required
#endif
unsigned pwn_stock17_uart_service(void){return *(volatile const uint8_t *)(uintptr_t)0x209be7;}
int pwn_uart_notify_thread_context(void){
    uint32_t exception;
    __asm volatile("mrs %0, ipsr":"=r"(exception));return exception==0;
}
