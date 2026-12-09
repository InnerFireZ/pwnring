/* Exact RT11C_1.00.17_251215 ONLY; selected by pinned-source prepare.py checks.
 * Original shared functions stay untouched. Patch physical call sites, never them. */
#include "platform.h"
#ifndef PWNRING_SELECT_STOCK17_NONRADIO_ABI
#error Select this object only through the exact stock17 ABI validation step
#endif
void runtime_display(const uint8_t *frame,unsigned length){
    if(frame&&length==16)((void (*)(const uint8_t *,unsigned))(uintptr_t)0x83af73)(frame,length);
}
void runtime_stock_single(unsigned cause){
    ((void (*)(unsigned))(uintptr_t)0x83b1a9)(cause);
}
void runtime_stock_hold(unsigned cause,short first,short second){
    ((void (*)(unsigned,short,short))(uintptr_t)0x838acb)(cause,first,second);
}
void runtime_stock_gap(const uint8_t message[8]){
    if(!message||message[0]||message[1])return;
    unsigned event=message[2]|((unsigned)message[3]<<8);
    /* Security prompts are consumed by the new policy; stock accepts/displays. */
    if(event>=6&&event<=10)return;
    /* Event.data is at offset19; the native dispatcher uses an aligned word LDR. */
    uint32_t words[2];uint8_t *copy=(uint8_t *)words;
    for(unsigned i=0;i<8;i++)copy[i]=message[i];
    ((void (*)(const uint8_t *))(uintptr_t)0x82ced9)(copy);
}
