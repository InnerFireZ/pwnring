#define ORBIT_CLOCK_TEST
#include "hid_clock.h"
#include <assert.h>
#include <stdio.h>
int main(void) {
 for(unsigned freq=32000;freq<=32768;freq+=768){
  struct orbit_clock c={0xfffff000u,0xfffffff0u,0,(uint16_t)freq};
  uint64_t total=0;
  for(unsigned i=0;i<20000;i++){
   uint32_t step=i==100?0xffffffffu:(i*773u)%30000u;
   total+=step;uint32_t expected=(uint32_t)(0xfffffff0ull+total*1000/freq);
   assert(orbit_clock_update(&c,c.ticks+step)==expected);
   assert(c.fraction<freq);
  }
 }
 puts("RTC clock PASS: both frequencies, fractional carry, raw/time wrap and long gaps");
}
