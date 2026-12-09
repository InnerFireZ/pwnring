/* Both pinned originals' post-RAM configuration, using public SDK types.
 * These are RAM-shadow writes, not fuse writes. Backup metadata does not
 * qualify its window; AppPatch updates retain their independent bounds. */
#include "otp.h"
#include "rtl876x_wdg.h"
#include "startup_target_config.h"
#include "platform.h"
_Static_assert(RESET_ALL==3,"Observed target watchdog mode");
void pwn_owned_target_config(void)
{
    uint32_t previous=runtime_irq_lock();
    OTP->bkp_data1_addr=0x01000000u;
    OTP->bkp_data1_size=0x00800000u;
    OTP->bp_enable=0;
    OTP->delay_10us_after_toggle_cs=6;
    OTP->checkForStackOverflow=1;
    OTP->printAllLogBeforeEnterDLPS=1;
    OTP->enableASSERT=1;
    OTP->logDisable=0;
    OTP->SWD_ENABLE=0;
    OTP->wdgConfigDivfactor=31;
    OTP->wdgConfigCntLimit=15;
    OTP->wdgEnableInRom=1;
    OTP->wdgMode=RESET_ALL;
    OTP->ota_timeout_total=240;
    OTP->ota_timeout_wait4_conn=60;
    OTP->ota_timeout_wait4_image_transfer=200;
    OTP->ota_timeout_ctittv=255;
    runtime_irq_unlock(previous);
}
