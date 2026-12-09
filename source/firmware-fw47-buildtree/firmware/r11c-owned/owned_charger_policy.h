#ifndef PWN_OWNED_CHARGER_POLICY_H
#define PWN_OWNED_CHARGER_POLICY_H
#include <stdint.h>
/* Real APP-only integer I2C backend supplied by board.c. A failed read leaves
 * output unchanged; a failed write may have taken effect and must not retry. */
int pwn_owned_charger_read(uint8_t reg,uint8_t *value);
int pwn_owned_charger_write(uint8_t reg,uint8_t value);
/* Ordered original8291c8 operations. Caller validates chip/power-good first.
 * Failure permanently refuses later attempts this boot. Successful explicit
 * transition calls may repeat, matching original829318/82932c. Result records
 * returned transactions, never hardware-safety approval. */
int pwn_owned_charger_configure(void);
/* Original828e46(1), only after successful configure and caller power-good. */
int pwn_owned_charger_activate(void);
/* Original829318:17 operations then repeat82914a(1), on observed PG loss. */
int pwn_owned_charger_power_lost(void);
#endif
