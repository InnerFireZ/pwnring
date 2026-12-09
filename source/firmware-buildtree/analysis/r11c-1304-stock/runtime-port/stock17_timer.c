/* Exact imports used by native829c90/829cbc; create failure must never reach start. */
#include "platform.h"
#include <stdbool.h>
#ifndef PWNRING_SELECT_STOCK17_TIMER_ABI
#error Select only through the pinned helper ABI and guarded-failure checks
#endif
int runtime_timer_start(void **handle,void (*callback)(void *),uint32_t ms){
    if(!handle||*handle||!callback||ms!=20)return 0;
    bool created=((bool (*)(void **,const char *,uint32_t,uint32_t,bool,void (*)(void *)))(uintptr_t)0x13635)
        (handle,(const char *)(uintptr_t)0x829cd4,1,ms,true,callback);
    if(!created||!*handle)return 0;
    if(((bool (*)(void **))(uintptr_t)0x13671)(handle))return 1;
    /* shortcut: failed cleanup retains one timer; qualify recovery if retries are introduced. */
    (void)((bool (*)(void **))(uintptr_t)0x136e1)(handle);
    return 0;
}
