#include "owned_app.h"
#include "owned_boot.h"
#include "board.h"
#include "trace.h"
#include "core_cmFunc.h"

/* Capture incoming registers before any stack change or logger call. */
__attribute__((naked)) int main(void)
{
    __asm volatile("mrs r0, msp\n"
                   "mrs r1, psp\n"
                   "mrs r2, control\n"
                   "mrs r3, primask\n"
                   "push {r4, lr}\n"
                   "bl pwn_owned_diag_main\n"
                   "pop {r4, pc}\n");
}

__attribute__((used,noinline)) int pwn_owned_diag_main(uint32_t msp,uint32_t psp,uint32_t control,uint32_t primask)
{
    uint32_t ipsr=__get_IPSR();
    DBG_DIRECT("PWNDIAG06 FEATURES OOB=%x SMP_OOB=%x SC_OOB=%x SC=%x",F_BT_OOB_SUPPORT,F_BT_LE_SMP_OOB_SUPPORT,F_BT_LE_4_2_SC_OOB_SUPPORT,F_BT_LE_4_2_SC_SUPPORT);
    DBG_DIRECT("PWNDIAG06 MAIN MSP=%x PSP=%x CONTROL=%x PRIMASK=%x",msp,psp,control,primask);
    DBG_DIRECT("PWNDIAG06 MAIN IPSR=%x",ipsr);
    if (!pwn_owned_boot_init()) {
        DBG_DIRECT("PWNDIAG06 STORAGE fail phase=%x",pwn_owned_startup_phase);
        return -1;
    }
    DBG_DIRECT("PWNDIAG06 BOARD begin");
    pwn_owned_board_init();
    DBG_DIRECT("PWNDIAG06 BOARD done faults=%x",pwn_owned_board_faults);
    DBG_DIRECT("PWNDIAG06 APP begin PRIMASK=%x",__get_PRIMASK());
    if (!pwn_owned_app_init()) {
        pwn_owned_startup_phase = PWN_OWNED_APP_INIT_FAILED;
        DBG_DIRECT("PWNDIAG06 APP fail phase=%x",pwn_owned_startup_phase);
        return -1;
    }
    pwn_owned_startup_phase = PWN_OWNED_APP_INIT_ACCEPTED;
    DBG_DIRECT("PWNDIAG06 APP accepted phase=%x",pwn_owned_startup_phase);
    /* SDK common_main remains the sole scheduler owner after main returns. */
    return 0;
}
