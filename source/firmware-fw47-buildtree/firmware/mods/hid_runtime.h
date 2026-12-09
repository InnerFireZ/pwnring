#ifndef ORBIT_HID_RUNTIME_H
#define ORBIT_HID_RUNTIME_H
#include <stdint.h>
#include "hid_core.h"
#include "hid_upload.h"
#include "keyboard_adapter.h"
#include "security_policy.h"
#include "hid_clock.h"
struct orbit_runtime {
    struct orbit_hid hid;
    struct orbit_upload upload;
    struct orbit_keyboard_state keyboard;
    struct sec_state security;
    struct orbit_clock clock;
    void *timer;
    uint32_t led_since, blocked_since, run_done_at;
    /* Owned by the real device passkey pager, never a synthetic passkey. */
    uint32_t passkey, passkey_started;
    uint8_t passkey_active;
    /* operational means executor timer available; owner/OTA recovery is independent. */
    uint8_t operational, timer_attempted, legacy_mode, target, intent, owner_departing, expected_disconnect;
    uint8_t queued_tick, queue_fault, blocked, last_status, last_led;
    uint8_t last_request[16], last_ack[16], cached;
};
struct orbit_runtime *orbit_runtime_state(void);
int orbit_runtime_owner(unsigned conn);
int orbit_runtime_active(void);
uint8_t qring_hid_register(void *callback);
void qring_text_handler(const uint8_t packet[16]);
void qring_button_single(unsigned cause);
void qring_button_hold(unsigned cause,short a,short b);
void qring_disconnected(void);
void qring_io_dispatch(uint32_t word0,uint32_t word1);
void qring_gap_dispatch(const uint8_t message[8]);
/* Implement with verified stack APIs. Zero means failure, never assumed success. */
int orbit_device_name(const char *name);
int orbit_device_restore_name(void);
int orbit_device_indicator(unsigned color);
int orbit_device_execution_indicator(unsigned color,int running);
/* Nonzero while passkey pages own the display; must expire after auth/window end. */
int orbit_device_pairing_tick(uint32_t now);
#endif
