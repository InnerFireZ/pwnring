/* Current-unit public os_sys_time_get ABI, after scheduler start.  GPIO's bounded
 * IRQ capture additionally checks APP-operational, null patch, AliOS mode and Hz
 * before entering the captured load/arithmetic path; see button-checks.json. */
#include "platform.h"
#ifndef PWNRING_SELECT_STOCK17_CLOCK_ABI
#error Select only with the captured public uptime API/units checks
#endif
unsigned runtime_frequency(void){return 1000;}
uint32_t runtime_ticks(void){
    return (uint32_t)((uint64_t (*)(void))(uintptr_t)0x13163)();
}
