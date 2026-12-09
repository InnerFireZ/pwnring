/* Original-entry fallback only: never replace these shared function entries. */
#include "platform.h"
#ifndef PWNRING_SELECT_STOCK17_TRANSPORT_ABI
#error Select only through pinned stock17 ABI validation and separate hook ownership review
#endif
uint32_t runtime_stock_uart(uint8_t c,uint8_t s,uint16_t i,uint32_t t,uint16_t n,uint8_t *p,runtime_post_cb *x){return ((runtime_write_cb)(uintptr_t)0x82dc07)(c,s,i,t,n,p,x);}
uint32_t runtime_stock_ota(uint8_t c,uint8_t s,uint16_t i,uint32_t t,uint16_t n,uint8_t *p,runtime_post_cb *x){return ((runtime_write_cb)(uintptr_t)0x82daef)(c,s,i,t,n,p,x);}
