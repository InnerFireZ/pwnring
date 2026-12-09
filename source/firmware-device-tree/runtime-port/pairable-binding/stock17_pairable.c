/* Stock17 SDK pairable submission only; genuine completion remains a separate source. */
#include "../../no-display-security/security_ports.h"
#include <stdint.h>
#ifndef PWNRING_SELECT_STOCK17_PAIRABLE_SUBMISSION_ABI
#error Select only with the pinned stock17 SDK submission ABI and pending-result checks
#endif

enum pair_result sec_port_apply_pairable(uint32_t token){
    if(!token)return PAIR_FAILED;
    /* BINDINGS.md records gap_set_pairable_mode's submission route, never APPLIED. */
    return ((unsigned (*)(void))(uintptr_t)0x83be69u)()==0?PAIR_PENDING:PAIR_FAILED;
}
