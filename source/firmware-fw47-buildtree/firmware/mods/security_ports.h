#ifndef ORBIT_SECURITY_PORTS_H
#define ORBIT_SECURITY_PORTS_H
#include <stdint.h>
/* Root supplies a six-digit, leading-zero-preserving display implementation.
 * Return success only after display preparation succeeds; key never goes over UART.
 */
int orbit_security_show_passkey(uint32_t six_digit_passkey);
#endif
