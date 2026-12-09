#ifndef PWNRING_OWNED_CLOCK_H
#define PWNRING_OWNED_CLOCK_H
#include <stdint.h>
uint32_t pwn_owned_clock_command(uint8_t conn,const uint8_t packet[16]);
void pwn_owned_clock_poll(uint32_t now_ms);
int pwn_owned_wall_clock(char text[5]);
#endif
