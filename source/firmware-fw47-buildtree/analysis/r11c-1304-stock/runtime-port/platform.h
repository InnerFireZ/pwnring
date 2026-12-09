#ifndef PWNRING_RUNTIME_PLATFORM_H
#define PWNRING_RUNTIME_PLATFORM_H
#include <stdint.h>
struct orbit_runtime;
struct runtime_anchor { uint32_t cookie; struct orbit_runtime *state; };
enum { RUNTIME_TICK, RUNTIME_SINGLE, RUNTIME_HOLD, RUNTIME_GAP, RUNTIME_COMMAND, RUNTIME_STACK_READY, RUNTIME_PAIR_APPLIED, RUNTIME_CCCD, RUNTIME_CONTROL, RUNTIME_FAULT };
struct runtime_event {
    uint32_t epoch,started_ms;
    uint8_t kind,cause,conn,peer_valid,peer[7],data[16];
};
/* Hardware functions remain UNBOUND. Pure queue ports are supplied by runtime_bridge.c. */
struct runtime_anchor *runtime_anchor_port(void); /* Private proven RAM; never a stock callback word. */
void *runtime_malloc(unsigned size);
void runtime_free(void *allocation);
uint32_t runtime_current_epoch(void); /* Queue epoch: lifecycle advance+copy commits atomically. */
uint32_t runtime_ticks(void);
unsigned runtime_frequency(void);
unsigned runtime_connection(void);
unsigned runtime_link(void);
unsigned runtime_brightness_on(void);
unsigned runtime_brightness_off(void);
uint32_t runtime_irq_lock(void);
void runtime_irq_unlock(uint32_t mask);
/* Queue bridge copies ENTIRE event; stale/unknown acceptance is not an app ACK. */
int runtime_enqueue_event(const struct runtime_event *);
void pwn_stock17_app_io(uint32_t first,uint32_t second); /* Selected APP-task call-site adapter. */
void runtime_mark_queue_fault(void); /* Atomic producer signal, not executor state mutation. */
int runtime_take_queue_fault(void); /* Application thread consumes that signal. */
int runtime_timer_start(void **handle,void (*tick)(void *),uint32_t ms); /* Selected port: fresh handle,20ms, one attempt. */
void runtime_notify(const uint8_t packet[16]);
void runtime_display(const uint8_t *frame,unsigned size);
void runtime_stock_single(unsigned cause);
void runtime_stock_hold(unsigned cause,short first,short second);
void runtime_stock_gap(const uint8_t message[8]);
int runtime_name_apply(const char *name); /* Completed name/advertisement update, never guessed success. */
int runtime_name_restore(void);
void runtime_disconnect(unsigned connection);
typedef uint32_t (*runtime_read_cb)(uint8_t,uint8_t,uint16_t,uint16_t,uint16_t *,const uint8_t **);
typedef void (*runtime_post_cb)(uint8_t,uint8_t,uint16_t,uint16_t,uint8_t *);
typedef uint32_t (*runtime_write_cb)(uint8_t,uint8_t,uint16_t,uint32_t,uint16_t,uint8_t *,runtime_post_cb *);
typedef void (*runtime_cccd_cb)(uint8_t,uint8_t,uint16_t,uint16_t);
struct runtime_gatt_callbacks { runtime_read_cb read; runtime_write_cb write; runtime_cccd_cb cccd; };
uint8_t runtime_server_register(uint8_t *,const uint8_t *,uint16_t,struct runtime_gatt_callbacks);
uint8_t runtime_server_send(uint8_t,uint8_t,uint16_t,const uint8_t *,uint16_t,uint32_t);
int runtime_hid_transport_inhibited(void); /* Boot-lifetime, unattributed HID completion fault. */
uint32_t runtime_stock_uart(uint8_t,uint8_t,uint16_t,uint32_t,uint16_t,uint8_t *,runtime_post_cb *);
uint32_t runtime_stock_ota(uint8_t,uint8_t,uint16_t,uint32_t,uint16_t,uint8_t *,runtime_post_cb *);
#endif
