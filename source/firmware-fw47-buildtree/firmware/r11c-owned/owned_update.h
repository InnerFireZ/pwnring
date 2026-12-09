#ifndef PWNRING_OWNED_UPDATE_H
#define PWNRING_OWNED_UPDATE_H
#include <stdint.h>
int pwn_owned_update_service_init(void);
/* ISR-safe read; update begin/reset also cancel pending physical input. */
int pwn_owned_update_busy(void);
/* APP-only: request one physical disconnect for failed or inactive OTA. */
void pwn_owned_update_poll(uint32_t now_ms);
void pwn_owned_update_disconnected(void);
#if PWNRING_UPDATE_ADMISSION_DIAGNOSTIC
/* Diagnostic request only; actual getter reads/logs are deferred to idle APP polling. */
void pwn_owned_update_layout_report_request(void);
#endif
#endif
