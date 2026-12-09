/* Private wake marker; replace APP-task BL826878, never the shared dispatcher. */
#include "platform.h"
#include "runtime_bridge.h"
#include "../no-display-security/security_ports.h"
#ifndef PWNRING_SELECT_STOCK17_APP_IO_ABI
#error Select only with the pinned APP queue/call-site checks
#endif
#define WAKE_FIRST 0x41574e50u
#define WAKE_SECOND 0x4b415745u
int runtime_queue_wakeup_request(void){
    uint32_t exception,mask;
    __asm__ volatile("mrs %0, ipsr\n\tmrs %1, primask":"=r"(exception),"=r"(mask)::"memory");
    if(exception||mask)return 0;
    const uint32_t message[2]={WAKE_FIRST,WAKE_SECOND};
    return ((int (*)(const uint32_t *))(uintptr_t)0x826899)(message)==1;
}
void pwn_stock17_app_io(uint32_t first,uint32_t second){
    if(first==WAKE_FIRST&&second==WAKE_SECOND){(void)qring_runtime_dispatch_queued();return;}
    unsigned event=first>>16;
    /* Legacy security messages have no qualified origin; preserve rejection, never autoaccept. */
    if(!(first&0xffff)&&event>=6&&event<=10){sec_port_pair_reply(second&255,event,0);return;}
    ((void (*)(uint32_t,uint32_t))(uintptr_t)0x82cfd7)(first,second);
}
