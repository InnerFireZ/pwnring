/* Source-only UART register/flag interpretation, not a display driver. */
#include <stddef.h>
#include "rtl876x_uart.h"
_Static_assert(UART0_REG_BASE == 0x40012000, "existing native display UART");
_Static_assert(offsetof(UART_TypeDef, LSR) == 0x14, "existing status read");
_Static_assert(offsetof(UART_TypeDef, RB_THR) == 0x24, "existing FIFO write");
_Static_assert(UART_TX_FIFO_SIZE == 16, "native batch size");
_Static_assert(UART_FLAG_TX_FIFO_EMPTY == 0x20, "native polled flag");
_Static_assert(UART_FLAG_TX_EMPTY == 0x40, "FIFO plus shift empty is separate");
_Static_assert(UART_FLAG_TX_DONE == 0x400, "waveform completion is separate");
