/* Public SDK layout only; contains no device OTP values. */
#include <stddef.h>
#include "otp.h"
_Static_assert(OTP_STRUCT_BASE+offsetof(T_OTP_CFG,timerQueueLength)+1==0x20037d,"UseAliOS byte");
_Static_assert(OTP_STRUCT_BASE+offsetof(T_OTP_CFG,os_tick_rate_HZ)==0x200484,"Scheduler Hz word");
const unsigned clock_otp_mode_byte=OTP_STRUCT_BASE+offsetof(T_OTP_CFG,timerQueueLength)+1;
const unsigned clock_otp_rate_word=OTP_STRUCT_BASE+offsetof(T_OTP_CFG,os_tick_rate_HZ);
