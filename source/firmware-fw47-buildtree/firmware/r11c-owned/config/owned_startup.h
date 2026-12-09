#ifndef PWNRING_OWNED_STARTUP_CONFIG_H
#define PWNRING_OWNED_STARTUP_CONFIG_H
#include "platform_autoconf.h"
#include "upperstack_config.h"
/* Bench API205 rejects read/write; this app offers no OOB pairing method. */
#undef F_BT_LE_SMP_OOB_SUPPORT
#define F_BT_LE_SMP_OOB_SUPPORT 0
#undef F_BT_LE_4_2_SC_OOB_SUPPORT
#define F_BT_LE_4_2_SC_OOB_SUPPORT 0
/* SDK-supported basic ROM logger; no app-side hosted stdio formatter. */
#undef ENABLE_FULL_FEATURED_DIRECT_LOG
#define ENABLE_FULL_FEATURED_DIRECT_LOG 0
/* No EVB OTP defaults, user-data window or alternate DFU main. The generated
 * SystemInit preserves boot-established settings after its proved RAM call. */
#undef SYSTEM_TRACE_ENABLE
#define SYSTEM_TRACE_ENABLE 0
#undef SUPPORT_NORMAL_OTA
#define SUPPORT_NORMAL_OTA 0
#endif
