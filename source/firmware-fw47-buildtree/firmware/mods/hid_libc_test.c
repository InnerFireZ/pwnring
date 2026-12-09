#define ORBIT_LIBC_TEST
#include "hid_libc.c"
#include <assert.h>
#include <string.h>
#include <stdio.h>
int main(void){
 uint8_t a[258],b[258];
 for(unsigned n=0;n<=256;n++){
  memset(a,0xa5,sizeof(a));memset(b,0x5a,sizeof(b));
  __aeabi_memcpy(a+1,b+1,n);assert(a[0]==0xa5&&a[n+1]==0xa5&&!memcmp(a+1,b+1,n));
  __aeabi_memclr4(a+1,n);assert(a[0]==0xa5&&a[n+1]==0xa5);
  for(unsigned i=1;i<=n;i++)assert(a[i]==0);
 }
 puts("Runtime memory helpers PASS; division thunk checked against stock ARM ABI separately");
}
