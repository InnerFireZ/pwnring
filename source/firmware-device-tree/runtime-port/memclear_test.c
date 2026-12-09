#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <assert.h>
#include <stdio.h>
extern void __aeabi_memclr(void *,size_t);
int main(void){
    uint8_t actual[2120],expected[2120];unsigned cases=0;
    for(unsigned offset=0;offset<4;offset++)for(unsigned n=0;n<=2108;n++){
        memset(actual,0xa5,sizeof(actual));memcpy(expected,actual,sizeof(actual));
        for(unsigned i=0;i<n;i++)expected[offset+i]=0;
        __aeabi_memclr(actual+offset,n);assert(!memcmp(actual,expected,sizeof(actual)));cases++;
    }
    printf("Shared generic byte clear: %u bounds/alignment cases PASS\n",cases);
}
