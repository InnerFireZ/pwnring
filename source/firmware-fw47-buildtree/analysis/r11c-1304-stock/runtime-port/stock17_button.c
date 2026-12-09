/* Exact physical sites only; no APP wake from GPIO/exception context. */
#include "private_store.h"
#ifndef PWNRING_SELECT_STOCK17_BUTTON_ABI
#error Select only with the physical source/context/private-span checks
#endif
#ifndef PWNRING_R11C_OS_MILLISECONDS
#error Physical timestamps require the qualified absolute OS-ms domain
#endif
struct button_store {
    uint32_t started,epoch,released;
    uint8_t flags,outer,old_down,clean;
};
#define ACTIVE 1u
#define RELEASED 2u
#define SLOT ((volatile struct button_store *)(uintptr_t)0x20eb28)
#define STOCK ((volatile uint8_t *)(uintptr_t)0x208594)
_Static_assert(sizeof(struct button_store)==16,"Pinned physical record");
_Static_assert(0x20eb28+sizeof(struct button_store)<=0x20ec00,"Physical record bounds");
__attribute__((always_inline)) static inline volatile struct button_store *storage(void){return runtime_anchor_port()?SLOT:0;}
static int clock_ready(void){
    struct orbit_runtime *s=orbit_runtime_state();
    return s&&s->operational&&s->clock.frequency==1000&&
        !*(volatile const uint32_t *)(uintptr_t)0x201580&&
        !(*(volatile const uint8_t *)(uintptr_t)0x20037d&1)&&
        *(volatile const uint32_t *)(uintptr_t)0x200484==100;
}
static int normal_context(void){
    uint32_t exception,mask;
    __asm__ volatile("mrs %0, ipsr\n\tmrs %1, primask":"=r"(exception),"=r"(mask)::"memory");
    return !exception&&!mask;
}
uint32_t pwn_stock17_button_gpio(void){
    volatile struct button_store *s=storage();
    if(s){
        uint32_t mask=runtime_irq_lock();
        s->outer=1;s->old_down=STOCK[0];s->clean=(STOCK[0]|STOCK[1]|STOCK[2])==0;
        runtime_irq_unlock(mask);
    }
    uint32_t result=((uint32_t (*)(void))(uintptr_t)0x83b53d)();
    if(s){
        uint32_t mask=runtime_irq_lock();
        /* Actual LOW executes its original inline clear; only matching DOWN can finish. */
        if(s->old_down&&!STOCK[0]&&(s->flags&ACTIVE)){
            if(clock_ready()){s->released=runtime_ticks();s->flags=RELEASED;}else s->flags=0;
        }
        s->outer=0;runtime_irq_unlock(mask);
    }
    return result;
}
uint32_t pwn_stock17_button_timer(void **handle,void (*callback)(void *),uint32_t ms,uint32_t periodic){
    volatile struct button_store *s=storage();
    if(s){
        uint32_t mask=runtime_irq_lock();
        if(s->outer&&STOCK[0]==1&&STOCK[1]==1){
            if(!s->old_down){
                s->flags=0;
                if(s->clean&&clock_ready()){
                    s->started=runtime_ticks();s->epoch=runtime_current_epoch();s->flags=ACTIVE;
                }
            }else if(!(s->flags&ACTIVE))s->flags=0;
        }
        runtime_irq_unlock(mask);
    }
    return ((uint32_t (*)(void **,void (*)(void *),uint32_t,uint32_t))(uintptr_t)0x829c91)(handle,callback,ms,periodic);
}
uint32_t pwn_stock17_button_release(void){
    /* Original standalone clear is reproduced here; never recurse through its trampoline. */
    STOCK[0]=0;
    volatile struct button_store *s=storage();
    if(s){uint32_t mask=runtime_irq_lock();s->flags=0;runtime_irq_unlock(mask);}
    return 0;
}
static int produce(int hold,unsigned cause,short first,short second){
    int normal=normal_context();volatile struct button_store *s=storage();if(!s)return 0;
    uint32_t mask=runtime_irq_lock(),started=s->started,epoch=s->epoch;unsigned flags=s->flags;
    if(!hold)s->flags=0; /* A short callback consumes its completed origin, even on fallback. */
    int valid=0;
    if(!normal||!clock_ready()||epoch!=runtime_current_epoch())goto done;
    if(hold){
        if(!(flags&ACTIVE)||!STOCK[0]||(cause!=0x12&&cause!=0x13))goto done;
        if((uint32_t)(runtime_ticks()-started)<(cause==0x12?1750u:4750u))goto done;
    }else if(!(flags&RELEASED)||STOCK[0]||(cause!=0x0f&&cause!=0x11)||
              (uint32_t)(s->released-started)>=1750)goto done;
    valid=1;
done:
    runtime_irq_unlock(mask);
    return valid&&qring_button_produce(hold,cause,first,second,epoch,started);
}
void pwn_stock17_button_short(unsigned cause){
    if(!produce(0,cause,0,0))runtime_stock_single(cause);
}
void pwn_stock17_button_hold(unsigned cause,short first,short second){
    if(!produce(1,cause,first,second))runtime_stock_hold(cause,first,second);
}
