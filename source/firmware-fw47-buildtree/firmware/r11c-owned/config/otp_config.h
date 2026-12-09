#ifndef OTP_CONFIG_H
#define OTP_CONFIG_H
/* Source-owned AppPatch update policy: no sample8MiB user-data window,
 * bank-switch test mode, FTL override or board/power/watchdog defaults.
 * Real SDK dfu_flash.c queries the vendor-established bank configuration.
 * SystemInit uses the separately reviewed retain-settings adaptation. */
#include "owned_startup.h"
#endif
