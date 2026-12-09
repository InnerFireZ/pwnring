#include "abi_candidate.h"
#include "platform.h"
#include "../platform-port/hal-check/buffer_stage.h"
int pwn_candidate_stored_level(unsigned conn,uint8_t *out){
    if(!out||conn>=255||!candidate_require_app_io())return 0;
    /* Stored strength never establishes current encryption or a connection epoch. */
    return pwnring_stage_level(candidate_native_stored_level,conn,out);
}
int pwn_candidate_raw_context(unsigned conn,uint8_t out[7]){
    if(!out||conn>=255||!candidate_require_app_io())return 0;
    struct {uint32_t before;uint8_t address[8];uint32_t type,after;} stage={0x59a317cd,{0,0,0,0,0,0,0x3c,0xc3},0xffffffff,0xca208f65};
    if(candidate_native_raw_address(conn,stage.address,(uint8_t *)&stage.type)!=1||
       stage.before!=0x59a317cd||stage.after!=0xca208f65||stage.address[6]!=0x3c||stage.address[7]!=0xc3)return 0;
    if((stage.type&0xffffff00u)!=0xffffff00u||((uint8_t)stage.type)>3)return 0;
    for(unsigned i=0;i<6;i++)out[i]=stage.address[i];out[6]=(uint8_t)stage.type;return 1;
}
int pwn_candidate_resolve(const uint8_t rpa[6],uint8_t out[7]){
    if(!rpa||!out||!candidate_require_app_io())return 0;
    return pwnring_stage_resolve(candidate_native_resolve,rpa,out);
}
int pwn_candidate_auth_wait(unsigned conn){
    return conn<255&&candidate_require_app_io()&&candidate_native_authenticate(conn)==0;
}
unsigned pwn_candidate_reject_pairing(unsigned conn,unsigned event){
    if(conn>=255||event<6||event>10||!candidate_require_app_io())return 255;
    if(event==6)return candidate_native_reject_display(conn,2);
    if(event==7)return candidate_native_reject_input(conn,0,2);
    if(event==8)return candidate_native_reject_oob(conn,2);
    if(event==9)return candidate_native_reject_numeric(conn,2);
    return candidate_native_reject_just_works(conn,2);
}
int pwn_candidate_le_capture(uint8_t type,const void *data){
    if(type!=0xb0)return candidate_old_le_callback(type,data);
    if(!data)return 0;
    const uint8_t *message=*(const uint8_t *const *)data;if(!message)return 0;
    uint8_t copy[8];for(unsigned i=0;i<8;i++)copy[i]=message[i];
    if(!candidate_require_ordered_producer(copy)){runtime_mark_queue_fault();return 0;}
    return candidate_publish_gap_copy(copy);
}
