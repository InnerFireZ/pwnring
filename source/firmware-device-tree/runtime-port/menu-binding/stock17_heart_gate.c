/* Exact native69 charging-query site only; return the existing refusal predicate. */
#include <stdint.h>
#ifndef PWNRING_SELECT_STOCK17_HEART_REQUEST_ABI
#error Select only with the pinned native69 frame-pointer and refusal-ACK checks
#endif
#ifndef PWNRING_NO_HEART_MEASUREMENT
#error Explicit manual heart-measurement removal required
#endif
unsigned pwn_stock17_heart_request_gate(const uint8_t *packet){
    if(!packet||packet[1]==1||packet[1]==6)return 1;
    return ((unsigned (*)(void))(uintptr_t)0x828ccfu)();
}
