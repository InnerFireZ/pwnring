/* ARMv6-M architectural PRIMASK only; no vendor addresses or guessed RTOS API. */
#include <stdint.h>
uint32_t runtime_irq_lock(void){
    uint32_t previous;
    __asm volatile("mrs %0, primask\ncpsid i" : "=r"(previous) :: "memory");
    return previous;
}
void runtime_irq_unlock(uint32_t previous){
    __asm volatile("msr primask, %0" :: "r"(previous) : "memory");
}
