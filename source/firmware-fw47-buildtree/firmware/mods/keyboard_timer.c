/* Exact113 ROM call sites corroborated by os_timer.h; hardware timing untested. */
#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
typedef void (*tick_cb)(void *);
#ifdef ORBIT_TIMER_TEST
extern bool timer_create(void **,const char *,uint32_t,uint32_t,bool,tick_cb);
extern bool timer_start(void **);
extern bool timer_stop(void **);
extern bool timer_delete(void **);
#else
#define timer_create ((bool (*)(void **,const char *,uint32_t,uint32_t,bool,tick_cb))(uintptr_t)0x13635)
#define timer_start ((bool (*)(void **))(uintptr_t)0x13671)
#define timer_stop ((bool (*)(void **))(uintptr_t)0x136bd)
#define timer_delete ((bool (*)(void **))(uintptr_t)0x136e1)
#endif
int orbit_keyboard_timer_start(void **handle,tick_cb tick,uint32_t period_ms) {
    if(!handle || *handle || !tick || period_ms<10 || period_ms>1000)return 0;
    if(!timer_create(handle,"orbit_hid",1,period_ms,true,tick))return 0;
    if(timer_start(handle))return 1;
    if(timer_delete(handle))*handle=NULL;
    return 0;
}
int orbit_keyboard_timer_stop(void **handle) {
    if(!handle)return 0;
    if(!*handle)return 1;
    if(!timer_stop(handle) || !timer_delete(handle))return 0;
    *handle=NULL;return 1;
}
