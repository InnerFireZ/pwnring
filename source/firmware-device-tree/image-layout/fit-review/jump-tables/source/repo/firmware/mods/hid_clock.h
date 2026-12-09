#ifndef ORBIT_HID_CLOCK_H
#define ORBIT_HID_CLOCK_H
#include <stdint.h>
struct orbit_clock { uint32_t ticks, millis, fraction; uint16_t frequency; };
#ifdef ORBIT_CLOCK_TEST
#define orbit_divide(a,b) ((a)/(b))
#else
#define orbit_divide(a,b) (((uint32_t (*)(uint32_t,uint32_t))(uintptr_t)0x83eeab)((a),(b)))
#endif
/* Call at least once per RTC wrap; split seconds before multiplying by 1000. */
static inline uint32_t orbit_clock_update(struct orbit_clock *c,uint32_t ticks) {
    uint32_t delta=ticks-c->ticks,seconds=orbit_divide(delta,c->frequency);
    uint32_t fraction=(delta-seconds*c->frequency)*1000+c->fraction;
    uint32_t ms=orbit_divide(fraction,c->frequency);
    c->ticks=ticks;c->fraction=fraction-ms*c->frequency;
    c->millis+=seconds*1000+ms;
    return c->millis;
}
#endif
