#ifndef PWNRING_RUNTIME_KEYBOARD_ADAPTER_H
#define PWNRING_RUNTIME_KEYBOARD_ADAPTER_H
#include <stdint.h>
struct orbit_keyboard_state {
    uint8_t subscribed,connection,registered,notify_enabled,suspended,service,registration_attempted;
    uint8_t last_report[8];
    uint8_t attrs[308] __attribute__((aligned(4)));
};
struct orbit_keyboard_state *orbit_keyboard_state(void);
int orbit_keyboard_authorized(uint8_t connection);
uint8_t orbit_keyboard_register(void *callback);
int orbit_keyboard_send(const uint8_t report[8]);
void orbit_keyboard_disconnected(void);
void orbit_keyboard_event(unsigned kind,unsigned conn,unsigned index,unsigned value);
#endif
