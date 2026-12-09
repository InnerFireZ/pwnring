#ifndef ORBIT_HID_CORE_H
#define ORBIT_HID_CORE_H
#include <stdint.h>
#include <stddef.h>

/* Portable core only. The device adapter must enforce owner authentication,
 * authorized HID-host identity, subscriptions and serialized calls. */
#define ORBIT_HID_HEADER 40u
#define ORBIT_HID_PROGRAM 1536u
#define ORBIT_HID_PROFILE (ORBIT_HID_HEADER + ORBIT_HID_PROGRAM)
enum orbit_hid_status { HID_IDLE, HID_READY, HID_RUNNING, HID_DONE, HID_CANCELLED, HID_ERROR };
struct orbit_hid {
#ifndef PWNRING_R11C_HOT_LAYOUT
    uint8_t profile[ORBIT_HID_PROFILE];
#endif
    uint16_t length, pc;
    uint8_t mode, connected, armed, running, phase, pending, neutral;
    enum orbit_hid_status status;
    uint32_t due, started;
#ifdef PWNRING_R11C_HOT_LAYOUT
    /* Target RAM only: short Thumb offsets for executor state; wire profile is unchanged. */
    uint8_t profile[ORBIT_HID_PROFILE];
#endif
};
int orbit_hid_valid(const uint8_t *p, size_t size);
void orbit_hid_init(struct orbit_hid *h);
int orbit_hid_load(struct orbit_hid *h, const uint8_t *p, size_t size);
int orbit_hid_enter(struct orbit_hid *h);
void orbit_hid_exit(struct orbit_hid *h);
const char *orbit_hid_name(const struct orbit_hid *h);
void orbit_hid_connected(struct orbit_hid *h, int authorized_and_subscribed);
int orbit_hid_arm(struct orbit_hid *h);
int orbit_hid_start(struct orbit_hid *h, uint32_t now);
void orbit_hid_cancel(struct orbit_hid *h);
int orbit_hid_poll(struct orbit_hid *h, uint32_t now, uint8_t report[8]);
void orbit_hid_sent(struct orbit_hid *h, uint32_t now);
/* Outside LEDs: 0 off, 1 green, 2 red; relative time since status transition. */
unsigned orbit_hid_led(enum orbit_hid_status state, uint32_t elapsed);
#endif
