#include "buffer_stage.h"
#include <assert.h>
#include <stdint.h>
#include <string.h>
#include <stdio.h>
static unsigned width=1,status,level=7,type,damage,calls;
static void write_enum(void *pointer,unsigned value){assert(((uintptr_t)pointer&3)==0);if(width==1)*(uint8_t *)pointer=(uint8_t)value;else *(uint32_t *)pointer=value;}
static unsigned query_level(unsigned connection,void *output){
    assert(connection==3);calls++;if(damage==1)((uint32_t *)output)[1]=0;if(damage==5)((uint32_t *)output)[-1]=0;
    if(damage!=2)write_enum(output,level);return status;
}
static int query_rpa(const uint8_t input[6],uint8_t output[6],void *enum_output){
    assert(input[5]==0x40);calls++;
    const uint8_t identity[6]={1,2,3,4,5,0xc0};for(unsigned i=0;i<6;i++)output[i]=identity[i];
    if(damage==1)((uint32_t *)enum_output)[1]=0;
    if(damage==3)output[6]=0;
    if(damage==4)((uint8_t *)input)[0]^=1;
    if(damage==5)((uint32_t *)enum_output)[-1]=0;
    if(damage==6)output[5]=0x40;
    if(damage!=2)write_enum(enum_output,type);return status==0;
}
int main(void){
    unsigned tests=0;uint8_t out=255,result[7],saved[7],rpa[6]={9,8,7,6,5,0x40};memset(saved,0x55,7);
    for(width=1;width<=4;width+=3){
        for(unsigned i=0;i<5;i++){
            static const unsigned allowed[5]={0,4,5,7,8};level=allowed[i];out=255;
            assert(pwnring_stage_level(query_level,3,&out)&&out==level);tests++;
        }
        for(type=0;type<=1;type++){
            memcpy(result,saved,7);assert(pwnring_stage_resolve(query_rpa,rpa,result));
            assert(!memcmp(result,(uint8_t[]){1,2,3,4,5,0xc0},6)&&result[6]==type);tests++;
        }
        level=7;out=255;status=7;assert(!pwnring_stage_level(query_level,3,&out)&&out==255);status=0;tests++;
        level=6;assert(!pwnring_stage_level(query_level,3,&out)&&out==255);level=7;tests++;
        for(damage=1;damage<=2;damage++){assert(!pwnring_stage_level(query_level,3,&out)&&out==255);tests++;}
        damage=5;assert(!pwnring_stage_level(query_level,3,&out)&&out==255);tests++;
        if(width==4){damage=0;level=0x10007;assert(!pwnring_stage_level(query_level,3,&out)&&out==255);level=7;tests++;}
        type=0;
        for(damage=1;damage<=5;damage++){
            memcpy(result,saved,7);assert(!pwnring_stage_resolve(query_rpa,rpa,result)&&!memcmp(result,saved,7));tests++;
        }
        damage=0;type=3;memcpy(result,saved,7);assert(!pwnring_stage_resolve(query_rpa,rpa,result)&&!memcmp(result,saved,7));tests++;
        damage=6;type=1;assert(!pwnring_stage_resolve(query_rpa,rpa,result)&&!memcmp(result,saved,7));damage=0;tests++;
        type=0;status=7;assert(!pwnring_stage_resolve(query_rpa,rpa,result)&&!memcmp(result,saved,7));status=0;tests++;
    }
    unsigned before=calls;assert(!pwnring_stage_level(0,3,&out));assert(!pwnring_stage_level(query_level,255,&out));rpa[5]=0xc0;assert(!pwnring_stage_resolve(query_rpa,rpa,result));assert(calls==before);
    printf("HAL buffer staging PASS: %u cases; 1/4-byte enum writes, alignment, canaries, failed queries, invalid values and immutable failed outputs\n",tests+3);
}
