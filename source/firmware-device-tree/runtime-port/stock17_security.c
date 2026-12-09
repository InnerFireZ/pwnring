/* Exact stock17 source ABIs. No controller completion or producer epoch is inferred. */
#include "../no-display-security/security_ports.h"
#include "../platform-port/hal-check/buffer_stage.h"
#include <stdint.h>
#ifndef PWNRING_SELECT_STOCK17_SECURITY_ABI
#error Select only through the pinned stock17 ABI validation step
#endif
static unsigned query_level(unsigned conn,void *out){return ((unsigned (*)(unsigned,void *))(uintptr_t)0x83c74d)(conn,out);}
static int query_resolve(const uint8_t *rpa,uint8_t *address,void *type){return ((int (*)(const uint8_t *,uint8_t *,void *))(uintptr_t)0x83c867)(rpa,address,type);}
unsigned sec_hal_get_level(unsigned conn,uint8_t *out){return pwnring_stage_level(query_level,conn,out)?0:255;}
static int raw_context(unsigned conn,uint8_t out[7]){
    if(!out||conn>=255)return 0;
    struct {uint32_t before;uint8_t address[8];uint32_t type,after;} stage={0x59a317cd,{0,0,0,0,0,0,0x3c,0xc3},0xffffffff,0xca208f65};
    if(((int (*)(unsigned,uint8_t *,uint8_t *))(uintptr_t)0x83c44b)(conn,stage.address,(uint8_t *)&stage.type)!=1||
       stage.before!=0x59a317cd||stage.after!=0xca208f65||stage.address[6]!=0x3c||stage.address[7]!=0xc3||
       (stage.type&0xffffff00u)!=0xffffff00u||(uint8_t)stage.type>3)return 0;
    for(unsigned i=0;i<6;i++)out[i]=stage.address[i];out[6]=(uint8_t)stage.type;return 1;
}
int sec_hal_link_context(unsigned conn,uint8_t out[7]){return raw_context(conn,out);}
int sec_hal_resolved_identity(unsigned conn,uint8_t out[7]){
    uint8_t before[7],identity[7],after[7];if(!out||!raw_context(conn,before))return 0;
    unsigned type=before[6],bits=before[5]>>6;
    if(type==0||type==2){for(unsigned i=0;i<6;i++)identity[i]=before[i];identity[6]=0;}
    else if((type==1||type==3)&&bits==3){for(unsigned i=0;i<6;i++)identity[i]=before[i];identity[6]=1;}
    else if(type!=1||bits!=1||!pwnring_stage_resolve(query_resolve,before,identity))return 0;
    if(!raw_context(conn,after))return 0;
    for(unsigned i=0;i<7;i++)if(before[i]!=after[i])return 0;
    /* Same raw tuple can recur after reconnect: only qualified producer epochs solve that. */
    for(unsigned i=0;i<7;i++)out[i]=identity[i];return 1;
}
static int exact_value(const void *value,unsigned size,unsigned low){
    const uint8_t *p=value;return p&&p[0]==low&&(size==1||p[1]==0);
}
unsigned sec_hal_gap_set(unsigned parameter,unsigned size,const void *value){
    unsigned expected=parameter==0x203?2:1;
    if(size!=expected||!value)return 255;
    const uint8_t *p=value;
    if(parameter==0x202){if(p[0]>1)return 255;}
    else if(parameter==0x203){if(!exact_value(value,size,1))return 255;}
    else if(parameter==0x204){if(!exact_value(value,size,3))return 255;}
    else if(parameter!=0x205||!exact_value(value,size,0))return 255;
    return ((unsigned (*)(unsigned,unsigned,const void *))(uintptr_t)0x83be37)(parameter,size,value);
}
unsigned sec_hal_bond_set(unsigned parameter,unsigned size,const void *value){
    if(parameter==0x214){if(size!=2||!exact_value(value,size,1))return 255;}
    else if((parameter!=0x212&&parameter!=0x213)||size!=1||!exact_value(value,size,0))return 255;
    return ((unsigned (*)(unsigned,unsigned,const void *))(uintptr_t)0x83c61d)(parameter,size,value);
}
unsigned sec_hal_pair_reply(unsigned conn,unsigned event,unsigned cause){
    if(conn>=255||event<6||event>10||(cause!=1&&cause!=2))return 255;
    if(event!=10)cause=2;
    if(event==6)return ((unsigned (*)(unsigned,unsigned))(uintptr_t)0x83c6bf)(conn,cause);
    if(event==7)return ((unsigned (*)(unsigned,uint32_t,unsigned))(uintptr_t)0x83c677)(conn,0,cause);
    if(event==8)return ((unsigned (*)(unsigned,unsigned))(uintptr_t)0x83c693)(conn,cause);
    if(event==9)return ((unsigned (*)(unsigned,unsigned))(uintptr_t)0x83c6d5)(conn,cause);
    return ((unsigned (*)(unsigned,unsigned))(uintptr_t)0x83c6a9)(conn,cause);
}
int sec_port_authenticate(unsigned conn){
    /* Native status0 ignores its internal result: this means WAIT only. */
    return conn<255&&((unsigned (*)(unsigned))(uintptr_t)0x83c64d)(conn)==0;
}
