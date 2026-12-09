#ifndef PWNRING_STOCK17_BUTTON_H
#define PWNRING_STOCK17_BUTTON_H
#include <stdint.h>
uint32_t pwn_stock17_button_gpio(void);
uint32_t pwn_stock17_button_timer(void **,void (*)(void *),uint32_t,uint32_t);
uint32_t pwn_stock17_button_release(void);
void pwn_stock17_button_short(unsigned);
void pwn_stock17_button_hold(unsigned,short,short);
#endif
