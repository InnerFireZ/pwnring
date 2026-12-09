/* Current-unit public os_sys_time_get ABI; normal APP context after scheduler start. */
#include "platform.h"
#ifndef PWNRING_SELECT_STOCK17_CLOCK_ABI
#error Select only with the captured public uptime API/units checks
#endif
unsigned runtime_frequency(void){return 1000;}
uint32_t runtime_ticks(void){
    return (uint32_t)((uint64_t (*)(void))(uintptr_t)0x13163)();
}
