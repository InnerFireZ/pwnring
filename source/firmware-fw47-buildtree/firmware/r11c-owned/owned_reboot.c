#include "owned_reboot.h"

int pwn_owned_reboot_frame(const uint8_t *value, uint16_t length) {
    if (!value || length != 16 || value[0] != 0x72 || value[1] != 0xf6 || value[15] != 0x68) return 0;
    for (unsigned i = 2; i < 15; i++) if (value[i]) return 0;
    return 1;
}
