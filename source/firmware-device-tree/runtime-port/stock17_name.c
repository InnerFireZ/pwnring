extern void __aeabi_memclr(void *,__SIZE_TYPE__);
/* RAM-only GAP parameter updates. Four constructor call-site hooks are mandatory. */
#include "private_store.h"
#ifndef PWNRING_SELECT_STOCK17_NAME_ABI
#error Select only with the pinned setter and constructor call-site checks
#endif
struct name_store { uint8_t capture,ok,seen; char name[40]; uint8_t adv[31]; };
#define NAME ((struct name_store *)(uintptr_t)0x20eadc)
_Static_assert(sizeof(struct name_store)==74,"Pinned name reservation");
_Static_assert(0x20eadc+sizeof(struct name_store)<=0x20ec00,"Name reservation overflow");
static int name_length(const char *name){
    unsigned n=0;
    if(!name)return 0;
    while(n<24&&name[n]){
        if((unsigned char)name[n]<32||(unsigned char)name[n]>126)return 0;
        n++;
    }
    return n&&n<24&&name[0]!=' '&&name[n-1]!=' '?n:0;
}
static void copy_name(const char *name,unsigned n){
    for(unsigned i=0;i<40;i++)NAME->name[i]=i<n?name[i]:0;
}
uint8_t pwn_stock17_name_get(unsigned param,void *out){
    uint8_t status=((uint8_t (*)(unsigned,void *))(uintptr_t)0x83be53)(param,out);
    if(NAME->capture){NAME->seen|=1;if(status||param!=0x200)NAME->ok=0;}
    return status;
}
uint8_t pwn_stock17_adv_set(unsigned param,unsigned length,const void *data){
    if(NAME->capture&&!NAME->ok)return 255;
    uint8_t status=((uint8_t (*)(unsigned,unsigned,const void *))(uintptr_t)0x83c315)(param,length,data);
    if(NAME->capture){NAME->seen|=param==0x261?2:param==0x262?8:0;if(status)NAME->ok=0;}
    return status;
}
uint8_t pwn_stock17_name_set(unsigned param,unsigned length,const void *data){
    if(NAME->capture){
        int n=name_length(data);
        if(!NAME->ok||param!=0x222||length!=40||!n){NAME->ok=0;return 255;}
        /* Native constructor owns24 bytes; supply the documented40-byte GAP buffer. */
        copy_name(data,n);data=NAME->name;
    }
    uint8_t status=((uint8_t (*)(unsigned,unsigned,const void *))(uintptr_t)0x83bf23)(param,length,data);
    if(NAME->capture){NAME->seen|=4;if(status)NAME->ok=0;}
    return status;
}
int runtime_name_apply(const char *name){
    if(!runtime_private_store_port())return 0;
    int n=name_length(name);if(!n)return 0;
    copy_name(name,n);
    __aeabi_memclr(NAME->adv,31);
    NAME->adv[0]=2;NAME->adv[1]=1;NAME->adv[2]=6;NAME->adv[3]=n+1;NAME->adv[4]=9;
    for(int i=0;i<n;i++)NAME->adv[i+5]=name[i];
    return pwn_stock17_adv_set(0x261,31,NAME->adv)==0&&pwn_stock17_name_set(0x222,40,NAME->name)==0;
}
int runtime_name_restore(void){
    if(!runtime_private_store_port())return 0;
    NAME->ok=1;NAME->seen=0;NAME->capture=1;
    ((void (*)(void))(uintptr_t)0x82d401)();
    NAME->capture=0;
    return NAME->ok&&NAME->seen==15;
}
