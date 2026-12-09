#include "private_store.h"
#include "event_queue.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
static struct {uint32_t before;struct pwn_private_store store;uint32_t after;} region;
struct runtime_event_queue runtime_event_queue_storage;
static struct pwn_private_store *port;
static uint32_t irq_mask;
struct pwn_private_store *runtime_private_store_port(void){return port;}
uint32_t runtime_irq_lock(void){uint32_t previous=irq_mask;irq_mask=1;return previous;}
void runtime_irq_unlock(uint32_t previous){assert(irq_mask==1);irq_mask=previous;}
int main(void){
 assert(!runtime_anchor_port()&&!runtime_malloc(sizeof(region.store.state)));runtime_free(0);
 memset(&region,0,sizeof(region));region.before=0x12345678;region.after=0xabcdef01;port=&region.store;
 assert(!runtime_anchor_port()&&!runtime_malloc(sizeof(region.store.state)));
 region.store.state.last_led=1;struct pwn_private_store dirty=region.store;assert(!pwn_private_initialize(port)&&!memcmp(port,&dirty,sizeof(dirty)));memset(port,0,sizeof(*port));
 runtime_event_queue_storage.epoch=1;assert(!pwn_private_initialize(port)&&!runtime_anchor_port());memset(&runtime_event_queue_storage,0,sizeof(runtime_event_queue_storage));
 irq_mask=1;assert(pwn_private_initialize(port)&&irq_mask==1&&runtime_anchor_port()==&port->anchor);irq_mask=0;
 assert(!pwn_private_initialize(port)&&!runtime_malloc(sizeof(port->state)-1));
 void *state=runtime_malloc(sizeof(port->state));assert(state==&port->state&&port->allocated&&!runtime_malloc(sizeof(port->state))&&!irq_mask);
 runtime_free((uint8_t *)state+4);assert(port->allocated);runtime_free(state);assert(!port->allocated);
 assert(runtime_malloc(sizeof(port->state))==state);port->anchor.cookie=0x50574e31;port->anchor.state=state;runtime_free(state);assert(port->allocated&&port->anchor.state==state&&!runtime_malloc(sizeof(port->state)));
 struct pwn_private_store live=*port;assert(!pwn_private_initialize(port)&&!memcmp(port,&live,sizeof(live)));
 port->anchor.cookie=0xdeadbeef;runtime_free(state);assert(port->allocated&&port->anchor.cookie==0xdeadbeef);
 assert(region.before==0x12345678&&region.after==0xabcdef01);
 puts("Private store PASS: address-free provider remains unbound, cold-zero-only init, dirty/live refusal, one allocation, occupied-anchor preservation, saved IRQ mask and redzones");
}
