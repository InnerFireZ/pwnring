#include "event_queue.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
static uint32_t irq_mask,wake_mask;
static int wakes,wake_ok=1,inject,consume_before_failure,delivered;
static struct runtime_event_queue *inject_queue;
uint32_t runtime_irq_lock(void){uint32_t previous=irq_mask;irq_mask=1;return previous;}
void runtime_irq_unlock(uint32_t mask){assert(irq_mask==1);irq_mask=mask;}
int runtime_queue_wakeup_request(void){
    wakes++;wake_mask=irq_mask;
    if(inject){inject=0;struct runtime_event next={0};next.kind=RUNTIME_COMMAND;next.epoch=event_queue_epoch(inject_queue);next.data[0]=99;assert(event_queue_push(inject_queue,&next)==EVENT_COPIED);}
    if(consume_before_failure){consume_before_failure=0;struct runtime_event out;assert(event_queue_pop(inject_queue,&out));delivered++;}
    return wake_ok;
}
static struct runtime_event record(unsigned value,uint32_t epoch){struct runtime_event e={0};e.kind=RUNTIME_COMMAND;e.epoch=epoch;e.data[0]=(uint8_t)value;return e;}
static struct runtime_event lifecycle(unsigned connected){struct runtime_event e={0};e.kind=RUNTIME_GAP;e.conn=0;e.peer_valid=1;e.peer[0]=99;e.data[2]=2;e.data[4]=0;e.data[5]=connected?2:0;return e;}
static void reset(struct runtime_event_queue *q){irq_mask=0;wake_ok=1;inject=consume_before_failure=delivered=0;wakes=0;event_queue_boot_init(q);assert(!irq_mask&&!event_queue_epoch(q));}
int main(void){
    struct runtime_event_queue q;struct runtime_event out;reset(&q);
    assert(sizeof(q)==600&&sizeof(out)==36&&!event_queue_pop(&q,&out));
    struct runtime_event source=record(11,0);assert(event_queue_push(&q,&source)==EVENT_COPIED);memset(&source,0xdd,sizeof(source));
    assert(event_queue_pop(&q,&out)&&out.data[0]==11&&out.kind==RUNTIME_COMMAND&&!event_queue_pop(&q,&out));
    for(unsigned round=0;round<50;round++){
        for(unsigned i=0;i<16;i++){source=record(i,0);assert(event_queue_push(&q,&source)==EVENT_COPIED);}
        for(unsigned i=0;i<16;i++){assert(event_queue_pop(&q,&out)&&out.data[0]==i);memset(&out,0xcc,sizeof(out));}
        assert(!event_queue_pop(&q,&out));
    }
    for(unsigned i=0;i<16;i++){source=record(i,0);assert(event_queue_push(&q,&source)==EVENT_COPIED);}
    source=record(17,0);assert(event_queue_push(&q,&source)==EVENT_BLOCKED&&q.count==0&&q.fault);
    assert(event_queue_pop(&q,&out)&&out.kind==RUNTIME_FAULT&&!event_queue_pop(&q,&out));
    assert(event_queue_push(&q,&source)==EVENT_BLOCKED);assert(event_queue_take_fault(&q));assert(!q.fault&&!q.count);
    assert(event_queue_push(&q,&source)==EVENT_COPIED);assert(event_queue_pop(&q,&out)&&out.data[0]==17);
    reset(&q);uint32_t a,b;struct runtime_event connect=lifecycle(1);
    assert(event_queue_lifecycle(&q,&connect,0,&a)==EVENT_COPIED&&a==1&&event_queue_epoch(&q)==1);
    source=record(21,a);assert(event_queue_push(&q,&source)==EVENT_COPIED);
    assert(event_queue_lifecycle(&q,&connect,a,&b)==EVENT_COPIED&&b==2);
    int before=wakes;assert(event_queue_push(&q,&source)==EVENT_STALE&&wakes==before);
    uint32_t unchanged=123;assert(event_queue_lifecycle(&q,&connect,a,&unchanged)==EVENT_STALE&&unchanged==123&&event_queue_epoch(&q)==b);
    assert(event_queue_pop(&q,&out)&&out.kind==RUNTIME_GAP&&out.epoch==a);
    assert(event_queue_pop(&q,&out)&&out.kind==RUNTIME_COMMAND&&out.epoch==a); /* Core must compare against latest epoch b. */
    assert(event_queue_pop(&q,&out)&&out.kind==RUNTIME_GAP&&out.epoch==b);
    assert(!event_queue_pop(&q,&out));
    source=record(31,a);source.kind=RUNTIME_PAIR_APPLIED;assert(event_queue_push(&q,&source)==EVENT_COPIED);
    assert(event_queue_pop(&q,&out)&&out.kind==RUNTIME_PAIR_APPLIED&&out.epoch==a); /* Global operation ticket is not a connection epoch. */
    source.kind=RUNTIME_HOLD;assert(event_queue_push(&q,&source)==EVENT_COPIED);assert(event_queue_pop(&q,&out)&&out.kind==RUNTIME_HOLD);
    reset(&q);irq_mask=1;source=record(44,0);assert(event_queue_push(&q,&source)==EVENT_COPIED&&irq_mask==1&&wake_mask==1);
    assert(event_queue_pop(&q,&out)&&irq_mask==1);event_queue_mark_fault(&q);assert(irq_mask==1&&event_queue_take_fault(&q)&&irq_mask==1);irq_mask=0;
    reset(&q);inject=1;inject_queue=&q;source=record(55,0);assert(event_queue_push(&q,&source)==EVENT_COPIED);
    assert(q.count==2&&event_queue_pop(&q,&out)&&out.data[0]==55&&event_queue_pop(&q,&out)&&out.data[0]==99);
    reset(&q);wake_ok=0;source=record(66,0);assert(event_queue_push(&q,&source)==EVENT_WAKE_UNKNOWN&&q.fault&&!q.count);
    assert(event_queue_pop(&q,&out)&&out.kind==RUNTIME_FAULT);assert(event_queue_take_fault(&q));wake_ok=1;
    assert(event_queue_push(&q,&source)==EVENT_COPIED&&event_queue_pop(&q,&out)&&out.data[0]==66);
    reset(&q);inject_queue=&q;consume_before_failure=1;wake_ok=0;source=record(67,0);
    assert(event_queue_push(&q,&source)==EVENT_WAKE_UNKNOWN&&delivered==1&&q.fault&&!q.count);
    assert(event_queue_pop(&q,&out)&&out.kind==RUNTIME_FAULT);assert(event_queue_take_fault(&q));
    reset(&q);q.epoch=UINT32_MAX;uint32_t last=0;
    assert(event_queue_lifecycle(&q,&connect,UINT32_MAX,&last)==EVENT_BLOCKED&&last==UINT32_MAX&&q.epoch_exhausted&&event_queue_epoch(&q)==UINT32_MAX);
    assert(event_queue_pop(&q,&out)&&out.kind==RUNTIME_FAULT);assert(event_queue_take_fault(&q));source=record(77,UINT32_MAX);
    assert(event_queue_push(&q,&source)==EVENT_BLOCKED&&event_queue_epoch(&q)==UINT32_MAX); /* Never wraps or silently reuses epoch0. */
    printf("Runtime queue PASS: %zu bytes/capacity16, owned FIFO wrap, full/wakeup faults quarantine pending work, lifecycle/stale epochs, reentrant producer, preserved IRQ mask and no epoch rollover reuse; wakeup remains mocked\n",sizeof(q));
}
