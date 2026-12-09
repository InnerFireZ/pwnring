#ifndef ORBIT_PAIRING_ACTIVATION_H
#define ORBIT_PAIRING_ACTIVATION_H
#include <stdint.h>
enum pair_result { PAIR_FAILED, PAIR_APPLIED, PAIR_PENDING };
enum pair_phase { PAIR_CLOSED, PAIR_CLOSING, PAIR_OPENING, PAIR_OPEN, PAIR_FAULT };
struct pair_activation {
    uint32_t token, deadline, expires;
    uint8_t phase, desired, pending, pending_open, fault, held;
};
/* Serialized app-thread ports. APPLIED means completed activation, not submission.
 * configure must always disable automatic security requests (bond parameter213). */
struct pair_ports {
    int (*configure)(int enabled,int transient);
    enum pair_result (*apply)(uint32_t token);
};
void pair_init(struct pair_activation *);
int pair_request(struct pair_activation *, const struct pair_ports *, int enabled, uint32_t now);
/* HID lease has no OPEN expiry; apply timeout/token/close rules remain. */
int pair_request_hid(struct pair_activation *, const struct pair_ports *, int enabled, uint32_t now);
void pair_complete(struct pair_activation *, const struct pair_ports *, uint32_t token, int success, uint32_t now);
void pair_tick(struct pair_activation *, const struct pair_ports *, uint32_t now);
int pair_is_open(const struct pair_activation *);
#endif
