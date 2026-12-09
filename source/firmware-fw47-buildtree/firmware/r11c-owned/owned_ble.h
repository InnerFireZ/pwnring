#ifndef PWNRING_OWNED_BLE_H
#define PWNRING_OWNED_BLE_H
#include <stdint.h>
#include "profile_server.h"
#include "app_msg.h"
struct pwn_owned_link { uint32_t epoch; uint8_t conn,peer[7]; };
int pwn_owned_app_context(void);
int pwn_owned_setup_context(void);
int pwn_owned_link_snapshot(unsigned conn,struct pwn_owned_link *out);
void pwn_owned_fail(void);
#ifndef PWNRING_FAILURE_SITE_DIAGNOSTIC
#define PWNRING_FAILURE_SITE_DIAGNOSTIC 0
#endif
#if PWNRING_FAILURE_SITE_DIAGNOSTIC != 0 && PWNRING_FAILURE_SITE_DIAGNOSTIC != 1
#error Failure-site diagnostic flag must be 0 or 1
#endif
#if PWNRING_FAILURE_SITE_DIAGNOSTIC
#if !defined(PWNRING_BENCH_UART_INPUT) || PWNRING_BENCH_UART_INPUT != 1
#error Failure-site diagnostics require explicit bench UART build
#endif
enum pwn_owned_failure_source {PWN_FAILURE_UNKNOWN=0,PWN_FAILURE_BLE=1,PWN_FAILURE_APP=2,PWN_FAILURE_UPDATE=3};
void pwn_owned_fail_at(unsigned source,unsigned line);
void pwn_owned_failure_report(void);
/* Metadata only; all output is deferred to the normal APP poll. */
void pwn_owned_auth_request_note(unsigned conn,uint32_t epoch,unsigned cause);
void pwn_owned_auth_status_note(unsigned conn,uint32_t epoch,unsigned cause,unsigned level,unsigned raw_match,unsigned owner_match,uint32_t generation,unsigned flags);
void pwn_owned_auth_status_diagnostics(void);
void pwn_owned_auth_policy_note(unsigned conn,uint32_t epoch,unsigned event,unsigned state,unsigned cause,uint32_t supplied,uint32_t before_generation,uint32_t after_generation,unsigned before_bits,unsigned after_bits,unsigned result);
#define PWN_OWNED_FAIL(source) pwn_owned_fail_at((source),__LINE__)
#else
#define PWN_OWNED_FAIL(source) pwn_owned_fail()
#endif
int pwn_owned_failed(void);
void pwn_owned_gap_status(const T_IO_MSG *message);
void pwn_owned_registration_complete(int success);
void pwn_owned_control_subscription(unsigned conn,unsigned service,unsigned index,unsigned bits);
void pwn_owned_services_disconnected(void);
int pwn_owned_services_init(void);
void pwn_owned_register_server_callback(void);
T_APP_RESULT pwn_owned_gap_callback(uint8_t kind,void *data);
int pwn_owned_set_name(const char *name);
void pwn_owned_begin_setup(void);
void pwn_owned_end_setup(void);
void pwn_owned_task_ready(void *handle);
int pwn_owned_stack_ready(void);
/* APP only, after actual queued runtime dispatch; never from an SDK callback. */
void pwn_owned_ready_poll(void);
void pwn_owned_watchdog_poll(void);
#endif
