/* Native8279f2/827a30 use this documented low-clock configuration byte. */
#include "platform.h"
#ifndef PWNRING_SELECT_STOCK17_CLOCK_ABI
#error Select only after the pinned native frequency-source checks
#endif
unsigned runtime_frequency(void){
    unsigned source=*(volatile const uint8_t *)(uintptr_t)0x2001ec;
    return source==0?32768:source==1?32000:0;
}
