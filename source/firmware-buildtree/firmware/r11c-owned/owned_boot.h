#ifndef PWNRING_OWNED_BOOT_H
#define PWNRING_OWNED_BOOT_H
#include <stdint.h>
enum pwn_owned_startup_phase {
    PWN_OWNED_COLD = 0,
    PWN_OWNED_INITIALIZING,
    PWN_OWNED_STORAGE_READY,
    PWN_OWNED_STORAGE_FAILED,
    PWN_OWNED_APP_INIT_FAILED,
    PWN_OWNED_APP_INIT_ACCEPTED
};
/* Diagnostic state only: APP_INIT_ACCEPTED never means asynchronous stack ready. */
extern volatile uint32_t pwn_owned_startup_phase;
#endif
