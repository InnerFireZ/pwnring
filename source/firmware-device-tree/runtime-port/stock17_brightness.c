/* Exact fields read by native stock17 frame constructor83affc..83b004. */
#include <stdint.h>
#ifndef PWNRING_SELECT_STOCK17_BRIGHTNESS_ABI
#error Select only after pinned stock17 literal/caller checks
#endif
unsigned runtime_brightness_on(void){return *(volatile const uint8_t *)(uintptr_t)0x20dbc3;}
unsigned runtime_brightness_off(void){return *(volatile const uint8_t *)(uintptr_t)0x20dbc4;}
