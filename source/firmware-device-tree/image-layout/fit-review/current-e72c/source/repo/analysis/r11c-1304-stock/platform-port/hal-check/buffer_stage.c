#include "buffer_stage.h"
#define GUARD_BEFORE 0x59a317cdu
#define GUARD_AFTER 0xca208f65u
static int enum_byte(uint32_t word,uint8_t *value){
    if((word&0xffffff00u)!=0&&(word&0xffffff00u)!=0xffffff00u)return 0;
    *value=(uint8_t)word;return 1;
}
int pwnring_stage_level(pwnring_level_query query,unsigned connection,uint8_t *output){
    if(!query||!output||connection>254)return 0;
    struct {uint32_t before,value,after;} stage={GUARD_BEFORE,0xffffffffu,GUARD_AFTER};
    if(query(connection,&stage.value)||stage.before!=GUARD_BEFORE||stage.after!=GUARD_AFTER)return 0;
    uint8_t value;if(!enum_byte(stage.value,&value)||(value!=0&&value!=4&&value!=5&&value!=7&&value!=8))return 0;
    *output=value;return 1;
}
int pwnring_stage_resolve(pwnring_rpa_query query,const uint8_t rpa[6],uint8_t output[7]){
    if(!query||!rpa||!output||(rpa[5]>>6)!=1)return 0;
    struct {uint32_t before;uint8_t address[8];uint32_t type,after;} stage={GUARD_BEFORE,{0xa5,0xa5,0xa5,0xa5,0xa5,0xa5,0x3c,0xc3},0xffffffffu,GUARD_AFTER};
    uint8_t input[6];for(unsigned i=0;i<6;i++)input[i]=rpa[i];
    if(!query(input,stage.address,&stage.type)||stage.before!=GUARD_BEFORE||stage.after!=GUARD_AFTER||stage.address[6]!=0x3c||stage.address[7]!=0xc3)return 0;
    for(unsigned i=0;i<6;i++)if(input[i]!=rpa[i])return 0;
    uint8_t type;if(!enum_byte(stage.type,&type)||type>1||(type&&(stage.address[5]>>6)!=3))return 0;
    for(unsigned i=0;i<6;i++)output[i]=stage.address[i];output[6]=type;return 1;
}
