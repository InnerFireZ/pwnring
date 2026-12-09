/* FW1.01.13 verified addresses. Never link against another stack image unchecked.
 * Current-peer and RPA identity APIs were traced from duplicate live code reads.
 */
#include "security_policy.h"
#include "security_ports.h"
#ifndef FN
#define FN(a,t) ((t)((uintptr_t)(a)|1u))
#endif
typedef unsigned (*set_param_fn)(unsigned,unsigned,const void *);
typedef unsigned (*conn_out_fn)(unsigned,void *);
typedef unsigned (*confirm_fn)(unsigned,unsigned);
typedef unsigned (*input_fn)(unsigned,unsigned,unsigned);

unsigned sec_port_level(unsigned conn){
    uint8_t level=0;
    /* 83d0d8/selector3610 resolves to this verified active implementation.
     * This reports stored key strength; sec_level ALSO requires current auth_valid.
     */
    return FN(0x83d0d8,conn_out_fn)(conn,&level)==0?level:0;
}
int sec_port_identity(unsigned conn,uint8_t out[7]){
    uint8_t address[6],type=255;
    typedef unsigned (*address_fn)(unsigned,uint8_t *,uint8_t *);
    typedef unsigned (*resolve_fn)(const uint8_t *,uint8_t *,uint8_t *);
    /* Active conn record getter, also used by the verified key-strength query. */
    if(!FN(0x81ecd0,address_fn)(conn,address,&type))return 0;
    if(type==1 && (address[5]>>6)==1){
        out[6]=255;
        /*370c ->8200a4: RPA only, matching key entry must contain remote IRK. */
        if(!FN(0x83d1f2,resolve_fn)(address,out,out+6))return 0;
        return out[6]==0 || (out[6]==1 && (out[5]>>6)==3);
    }
    if(type>3 || ((type&1) && (address[5]>>6)!=3))return 0;
    for(unsigned i=0;i<6;i++)out[i]=address[i];
    out[6]=type&1; /*2/3 are controller-resolved public/random identity types. */
    return 1;
}
int sec_port_pairable(int enabled){
    uint8_t zero=0,one=1;
    uint16_t requirements=0x0d; /* Bonding + MITM + request Secure Connections. */
    set_param_fn gap=FN(0x83c7c2,set_param_fn),bond=FN(0x83cfa8,set_param_fn);
    if(gap(0x202,1,&zero)!=0)return 0;
    if(!enabled)return 1;
    /* Exact 2-byte flag widths from stock82d5f4; header prose differs. */
    if(gap(0x203,2,&requirements) || gap(0x204,1,&zero) ||
       bond(0x212,1,&zero) || bond(0x214,2,&requirements) ||
       bond(0x213,1,&one))return 0;
    return gap(0x202,1,&one)==0;
}
int sec_port_display_passkey(unsigned conn){
    uint32_t key=0;
    return FN(0x83cfec,conn_out_fn)(conn,&key)==0 && key<=999999 && orbit_security_show_passkey(key);
}
void sec_port_disconnect(unsigned conn){
    (void)FN(0x83ce32,unsigned (*)(unsigned))(conn);
}
void sec_port_pair_reply(unsigned conn,unsigned event,int accept){
    unsigned cause=accept?1:2;
    if(event==6)(void)FN(0x83d04a,confirm_fn)(conn,cause);
    else if(event==7)(void)FN(0x83d002,input_fn)(conn,0,2);
    else if(event==10)(void)FN(0x83d034,confirm_fn)(conn,2);
    else sec_port_disconnect(conn); /* Unsupported OOB/numeric-confirm fallback. */
}
