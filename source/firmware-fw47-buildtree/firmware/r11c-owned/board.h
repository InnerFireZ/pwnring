#ifndef PWNRING_OWNED_BOARD_H
#define PWNRING_OWNED_BOARD_H
#include <stdint.h>
/* Current R11C display UART; never multiplex diagnostic logs onto it. */
#define UART_TX_PIN 8
#ifndef PWNRING_BENCH_UART_INPUT
#define PWNRING_BENCH_UART_INPUT 0
#endif
#if PWNRING_BENCH_UART_INPUT != 0 && PWNRING_BENCH_UART_INPUT != 1
#error Bench UART flag must be0 or1
#endif
#if PWNRING_BENCH_UART_INPUT
#define UART_RX_PIN 25
#else
#define UART_RX_PIN 33
#endif
#define PWNRING_BUTTON_PIN 9
#if defined(LOG_UART_MULTIPLEXING) && LOG_UART_MULTIPLEXING
#error Disable LOG_UART_MULTIPLEXING for the current-ring display UART
#endif
void pwn_owned_board_init(void);
void pwn_owned_board_poll(uint32_t now_ms);
/* Queue admission only; never visible display completion. */
enum { PWN_DISPLAY_BLOCKED=-1,PWN_DISPLAY_FULL=0,PWN_DISPLAY_COPIED=1 };
int pwn_owned_display_submit(const uint8_t *frame,unsigned size);
void GPIO9_Handler(void);
void pwn_owned_board_cancel_input(void);
extern volatile uint32_t pwn_owned_board_faults;
enum {
 PWN_BOARD_BAD_CONTEXT=1u,PWN_BOARD_DISPLAY_FULL=2u,
 PWN_BOARD_INPUT_OVERFLOW=4u,PWN_BOARD_EDGE_CLOCK_MISSING=8u,
 PWN_BOARD_TIME_MISSING=16u,PWN_BOARD_BATTERY_MISSING=32u,
 PWN_BOARD_INPUT_REJECTED=64u,PWN_BOARD_UPDATE_BUSY=128u,PWN_BOARD_DISPLAY_TIMEOUT=256u
};
/* Guarded source provider; IRQ time shares APP now_ms's absolute domain. */
int pwn_owned_edge_clock_ms(uint32_t *milliseconds);
/* Fresh converted ADC percentage only; does not imply known PMIC/charging state. */
int pwn_owned_battery_percent(uint8_t *percent);
/* Fresh trimmed factory-mode window only, 2400..4500mV; no fallback estimate. */
int pwn_owned_battery_voltage_mv(uint16_t *millivolts);
/* Both fields require actual fresh source data; charging must be0/1. */
int pwn_owned_battery_status(uint8_t *percent,uint8_t *charging);
#if PWNRING_BENCH_UART_INPUT
void pwn_owned_charger_before_stack_probe(void);
/* Read-only APP HOLD snapshot; not a Bluetooth or UART input command. */
void pwn_owned_battery_transport_diagnostics(uint32_t now_ms);
#endif
/* APP-only bounded bus backend; failed writes are not replayed this boot. */
int pwn_owned_charger_read(uint8_t reg,uint8_t *value);
int pwn_owned_charger_write(uint8_t reg,uint8_t value);
/* Integer-only boundary to the isolated small-enum public ADC library bridge. */
enum { PWN_ADC_FACTORY=1,PWN_ADC_ORIGINAL_FALLBACK=2 };
/* Returns the selected mode, never a fabricated factory-calibration success. */
int pwn_owned_adc_calibration_init(void);
unsigned pwn_owned_adc_mode(void);
int pwn_owned_adc_voltage_mv(uint16_t raw,uint32_t *battery_mv);
int pwn_owned_wall_clock(char text[5]);
int pwn_owned_led_request(uint8_t conn,uint8_t mode,uint8_t speed);
/* APP-only OTA gate: cancel manual patterns and prove the optical output is dark. */
int pwn_owned_board_prepare_update(void);
#endif
