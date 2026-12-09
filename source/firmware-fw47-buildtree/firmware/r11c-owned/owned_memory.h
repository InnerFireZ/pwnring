#ifndef PWNRING_OWNED_MEMORY_H
#define PWNRING_OWNED_MEMORY_H
#include <stddef.h>
#include <stdint.h>
static inline void pwn_copy(void *to,const void *from,size_t n){uint8_t *d=to;const uint8_t *s=from;while(n--)*d++=*s++;}
static inline void pwn_fill(void *to,unsigned value,size_t n){uint8_t *d=to;while(n--)*d++=(uint8_t)value;}
static inline int pwn_compare(const void *a,const void *b,size_t n){const uint8_t *x=a,*y=b;while(n--){if(*x!=*y)return 1;x++;y++;}return 0;}
#endif
