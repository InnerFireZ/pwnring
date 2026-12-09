#include <stddef.h>
#include "rtl876x_uart.h"
_Static_assert(sizeof(UART_InitTypeDef)==28,"native config size");
_Static_assert(offsetof(UART_InitTypeDef,UART_DmaEn)==20,"native DMA field");
_Static_assert(offsetof(UART_InitTypeDef,UART_TxDmaEn)==22,"native TX DMA field");
_Static_assert(offsetof(UART_InitTypeDef,UART_RxDmaEn)==24,"native RX DMA field");
_Static_assert(UART_INT_TX_FIFO_EMPTY==2,"TX-empty interrupt mask");
_Static_assert(UART_INT_RX_IDLE==128,"initializer disabled RX-idle mask");
