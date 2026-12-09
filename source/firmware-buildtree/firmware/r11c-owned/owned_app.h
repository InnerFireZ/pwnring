#ifndef PWNRING_OWNED_APP_H
#define PWNRING_OWNED_APP_H
#include <stdint.h>

/* Source-owned SDK application; these do not call the old application's task. */
int pwn_owned_boot_init(void);
void pwn_owned_board_init(void);
int pwn_owned_app_init(void);
void pwn_owned_board_poll(uint32_t now_ms);

#endif
