#ifndef PWNRING_NO_DISPLAY_KEYBOARD_ATTRIBUTES_H
#define PWNRING_NO_DISPLAY_KEYBOARD_ATTRIBUTES_H
#include <stdint.h>
#include "gatt.h"
/* Offline R11C schema fixture; no service registration or hardware binding. */
extern const uint8_t pwn_keyboard_map[45];
extern const uint8_t pwn_keyboard_schema[11][7];
#endif
