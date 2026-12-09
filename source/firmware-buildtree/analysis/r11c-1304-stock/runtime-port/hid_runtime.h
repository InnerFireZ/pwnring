#ifndef PWNRING_R11C_RUNTIME_H
#define PWNRING_R11C_RUNTIME_H
#include <stdint.h>
#include "platform.h"
#include "hid_core.h"
#include "hid_upload.h"
#include "keyboard_adapter.h"
#include "../no-display-security/security_policy.h"
/* Generic C division, never the old R12 ROM divide address. */
#define ORBIT_CLOCK_TEST
#include "hid_clock.h"
enum orbit_auto_stage { AUTO_NONE, AUTO_NEXT, AUTO_BOUND, AUTO_RUNNING, AUTO_RETURN };
struct orbit_runtime {
#ifdef PWNRING_R11C_HOT_LAYOUT
    uint8_t operational,timer_attempted,legacy_mode,target,intent,owner_departing,connection_valid,auto_stage;
    uint8_t blocked,last_status,last_led,cached;
    struct orbit_upload upload;
    uint8_t last_request[16],last_ack[16];
    void *timer;
    uint32_t led_since,blocked_since,epoch,policy_generation,claim_at,armed_at,done_at,auto_epoch,auto_generation;
    struct orbit_clock clock;
    struct sec_state security;
    struct orbit_keyboard_state keyboard;
    struct orbit_hid hid;
#else
    struct orbit_hid hid;
    struct orbit_upload upload;
    struct orbit_keyboard_state keyboard;
    struct sec_state security;
    struct orbit_clock clock;
    void *timer;
    uint32_t led_since,blocked_since,epoch,policy_generation,claim_at,armed_at,done_at,auto_epoch,auto_generation;
    uint8_t operational,timer_attempted,legacy_mode,target,intent,owner_departing,connection_valid,auto_stage;
    uint8_t blocked,last_status,last_led;
    uint8_t last_request[16],last_ack[16],cached;
#endif
};
struct orbit_runtime *orbit_runtime_state(void);
int orbit_runtime_owner(unsigned conn);
int orbit_runtime_active(void);
uint8_t qring_hid_register(void *callback);
/* Producers ONLY copy into the app queue. Epoch/peer/start time are captured at production. */
int qring_command_produce(const uint8_t packet[16],unsigned conn,uint32_t epoch,const uint8_t peer[7]);
/* Non-lifecycle GAP only when linked with runtime_bridge: use its atomic lifecycle API. */
int qring_gap_produce(const uint8_t message[8],uint32_t epoch,const uint8_t peer[7]);
int qring_button_produce(int hold,unsigned cause,short first,short second,uint32_t epoch,uint32_t started_ms);
int qring_signal_produce(unsigned kind,uint32_t epoch,uint32_t token,int success);
int qring_keyboard_produce(unsigned kind,unsigned conn,unsigned index,unsigned value,uint32_t epoch,const uint8_t peer[7]);
/* ONLY normal mutation/stack/display entry; runs on the application IO thread. */
void qring_runtime_dispatch(const struct runtime_event *);
/* OTA and ordinary UART remain stock paths, independently of keyboard RAM/ownership. */
uint32_t pwn_uart_write(uint8_t,uint8_t,uint16_t,uint32_t,uint16_t,uint8_t *,runtime_post_cb *,uint32_t,const uint8_t[7]);
uint32_t pwn_ota_write(uint8_t,uint8_t,uint16_t,uint32_t,uint16_t,uint8_t *,runtime_post_cb *);
int orbit_device_name(const char *name);
int orbit_device_restore_name(void);
int orbit_device_indicator(unsigned color);
int orbit_device_execution_indicator(unsigned color,int running);
#endif
