/* Exact current-unit masked clock contract, qualified in stock17 button/clock receipts. */
#include "board.h"
#include "owned_ble.h"
#include "../../analysis/r11c-1304-stock/runtime-port/hid_runtime.h"
#include "os_sched.h"
#include "otp.h"
#include <stddef.h>
#if !defined(PWNRING_R11C_OS_MILLISECONDS)
#error The edge and APP clock must share the selected absolute millisecond domain
#endif
_Static_assert(OTP_STRUCT_BASE+offsetof(T_OTP_CFG,timerQueueLength)+1==0x20037d,"Qualified AliOS guard byte");
_Static_assert(OTP_STRUCT_BASE+offsetof(T_OTP_CFG,os_tick_rate_HZ)==0x200484,"Qualified clock-rate guard");
#ifdef PWNRING_OWNED_EDGE_CLOCK_HOST_TEST
extern volatile uint32_t pwn_edge_clock_patch,pwn_edge_clock_hz;
extern volatile uint8_t pwn_edge_clock_mode;
#define TIME_PATCH pwn_edge_clock_patch
#define ALIOS_BIT (pwn_edge_clock_mode&1u)
#define TICK_HZ pwn_edge_clock_hz
#else
#if !defined(__ARM_ARCH_6M__)
#error Exact Cortex-M0 current-unit clock binding only
#endif
/* Public SDK symbol exports pin this patch pointer; no callable hook is installed. */
#define TIME_PATCH (*(volatile const uint32_t *)(uintptr_t)0x201580)
#define ALIOS_BIT (((volatile const T_OTP_CFG *)(uintptr_t)OTP_STRUCT_BASE)->UseAliOS)
#define TICK_HZ (*(volatile const uint32_t *)(uintptr_t)(OTP_STRUCT_BASE+offsetof(T_OTP_CFG,os_tick_rate_HZ)))
#endif
int pwn_owned_edge_clock_ms(uint32_t *milliseconds){
 if(!milliseconds||((uintptr_t)milliseconds&3u))return 0;
 uint32_t prior=runtime_irq_lock();
 struct orbit_runtime *state=orbit_runtime_state();
 int valid=!pwn_owned_failed()&&state&&state->operational&&state->clock.frequency==1000&&TIME_PATCH==0&&!ALIOS_BIT&&TICK_HZ==100;
 uint32_t sample=0;
 if(valid)sample=(uint32_t)os_sys_time_get();
 runtime_irq_unlock(prior);
 if(!valid)return 0;
 *milliseconds=sample;return 1;
}
