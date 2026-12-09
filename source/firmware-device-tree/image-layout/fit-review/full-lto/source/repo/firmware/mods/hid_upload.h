#ifndef ORBIT_HID_UPLOAD_H
#define ORBIT_HID_UPLOAD_H
#include "hid_core.h"
struct orbit_upload {
    uint16_t expected, received;
    uint8_t active;
};
/* Caller serializes this receiver with the executor; ownership is checked again
 * for every command. A successful begin deliberately discards the old RAM script. */
unsigned orbit_upload_command(struct orbit_upload *u, struct orbit_hid *h,
                              const uint8_t packet[16], int owner_authorized);
#endif
