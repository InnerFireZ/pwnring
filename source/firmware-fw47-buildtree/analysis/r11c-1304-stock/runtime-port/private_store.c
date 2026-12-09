#include "private_store.h"
#include "event_queue.h"
#include <stddef.h>
#include "trace.h"
#if UINTPTR_MAX==UINT32_MAX
_Static_assert(sizeof(struct pwn_private_store)==2144,"Private prefix/state RAM budget");
_Static_assert(offsetof(struct pwn_private_store,state)==16,"State follows8-byte anchor and8-byte metadata");
#endif
#define PRIVATE_READY 0x50575231u
static int zero_bytes(const void *pointer,unsigned size){
    const uint8_t *p=pointer;for(unsigned i=0;i<size;i++)if(p[i])return 0;return 1;
}
int pwn_private_initialize(struct pwn_private_store *store){
    if(!store||((uintptr_t)store&3))return 0;
    uint32_t mask=runtime_irq_lock();
    int valid=zero_bytes(store,sizeof(*store))&&zero_bytes(&runtime_event_queue_storage,sizeof(runtime_event_queue_storage));
    if(valid)store->ready=PRIVATE_READY;
    runtime_irq_unlock(mask);return valid;
}
struct runtime_anchor *runtime_anchor_port(void){
    struct pwn_private_store *store=runtime_private_store_port();
    return store&&!((uintptr_t)store&3)&&store->ready==PRIVATE_READY?&store->anchor:0;
}
void *runtime_malloc(unsigned size){
    struct pwn_private_store *store=runtime_private_store_port();
    DBG_DIRECT("PWNDIAG06 ALLOC port=%x size=%x expected=%x",(unsigned)(uintptr_t)store,size,(unsigned)sizeof(store->state));
    if(!store||((uintptr_t)store&3)||size!=sizeof(store->state)){DBG_DIRECT("PWNDIAG06 ALLOC reject=port_alignment_size");return 0;}
    uint32_t mask=runtime_irq_lock();
    int valid=store->ready==PRIVATE_READY&&!store->allocated&&!store->anchor.cookie&&!store->anchor.state;
    unsigned rejects=(store->ready!=PRIVATE_READY?1u:0u)|(store->allocated?2u:0u)|(store->anchor.cookie?4u:0u)|(store->anchor.state?8u:0u);
    if(valid)store->allocated=1;
    runtime_irq_unlock(mask);DBG_DIRECT("PWNDIAG06 ALLOC valid=%x rejects=%x",(unsigned)valid,rejects);return valid?&store->state:0;
}
void runtime_free(void *allocation){
    struct pwn_private_store *store=runtime_private_store_port();
    if(!store||((uintptr_t)store&3)||allocation!=&store->state)return;
    uint32_t mask=runtime_irq_lock();
    /* A committed or unexpectedly occupied anchor is never reset by free. */
    if(store->ready==PRIVATE_READY&&!store->anchor.cookie&&!store->anchor.state)store->allocated=0;
    runtime_irq_unlock(mask);
}
