#define ORBIT_CLOCK_TEST
#include "hid_clock.h"
#include <assert.h>
#include <stdio.h>
int main(void){
    const unsigned frequencies[]={1000,32000,32768};
    for(unsigned f=0;f<3;f++){
        unsigned frequency=frequencies[f];
        struct orbit_clock c={0xfffff000u,0xfffffff0u,0,(uint16_t)frequency};
        uint64_t total=0;
        for(unsigned i=0;i<20000;i++){
            uint32_t step=i==100?0xffffffffu:(i*773u)%30000u;
            total+=step;
            uint32_t expected=(uint32_t)(0xfffffff0ull+total*1000/frequency);
            assert(orbit_clock_update(&c,c.ticks+step)==expected&&c.fraction<frequency);
        }
    }
    /* Millisecond uptime and executor deadlines share the same modulo32 domain. */
    struct orbit_clock ms={0xfffffff0u,0xfffffff0u,0,1000};
    for(unsigned i=0;i<10000;i++){
        uint32_t now=ms.ticks+(i*7919u)%100000u;
        assert(orbit_clock_update(&ms,now)==now&&!ms.fraction);
    }
    puts("Clock units PASS: 1000/32000/32768Hz, fractional carry, long gaps and modulo32 uptime/deadline equivalence");
}
