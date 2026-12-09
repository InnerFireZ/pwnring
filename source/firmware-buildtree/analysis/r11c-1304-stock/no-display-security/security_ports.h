#ifndef PWNRING_NO_DISPLAY_SECURITY_PORTS_H
#define PWNRING_NO_DISPLAY_SECURITY_PORTS_H
#include "security_policy.h"
/* ALL HAL functions require verified R11C implementations; none has a ROM address. */
unsigned sec_hal_gap_set(unsigned parameter,unsigned size,const void *value);
unsigned sec_hal_bond_set(unsigned parameter,unsigned size,const void *value);
/* This is a byte-sized PORT output, not the SDK enum ABI. Hardware bindings must
 * stage get_sec_level into an aligned, initialized SDK enum/u32, validate the
 * status/value, then copy one byte. Never forward this pointer to selector3610. */
unsigned sec_hal_get_level(unsigned conn,uint8_t *level);
/* RPA resolution likewise stages its enum address type separately; never pass
 * out+6 straight to selector370c. Validate type before copying the normalized byte. */
int sec_hal_resolved_identity(unsigned conn,uint8_t out[7]);
/* SDK le_get_conn_addr3502 explicitly uses a uint8_t address-type output. */
int sec_hal_link_context(unsigned conn,uint8_t out[7]);
unsigned sec_hal_pair_reply(unsigned conn,unsigned event,unsigned cause);
enum pair_result sec_port_apply_pairable(uint32_t token);
/* Declared in security_policy.h; deliberately not implemented here. */
/* int sec_port_authenticate(unsigned conn); */
#endif
