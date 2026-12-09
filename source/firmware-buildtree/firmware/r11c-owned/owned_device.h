#ifndef PWNRING_OWNED_DEVICE_H
#define PWNRING_OWNED_DEVICE_H
/* APP-only bounded retry of the latest unqueued indicator, including OFF. */
void pwn_owned_device_poll(void);
void pwn_owned_device_cancel_pending(void);
#endif
