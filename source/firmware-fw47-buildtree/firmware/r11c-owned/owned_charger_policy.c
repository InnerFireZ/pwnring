/* Fixed current-R11C8291c8 policy: raw encoded register fields, no guessed units. */
#include "owned_charger_policy.h"
#include "trace.h"
struct field {uint8_t reg,mask,shift,value;};
static uint8_t failed,configured;
static const struct field normal[]={
 {5,1,7,0}, {5,3,5,0}, {0,15,4,9}, {0,15,0,15},
 {1,7,0,4}, {2,63,0,1}, {3,15,4,9}, {7,1,7,1},
 {3,15,0,1}, {4,63,2,40}, {4,1,0,0}, {4,1,1,1},
 {5,1,4,1}, {5,3,1,1}, {6,1,7,0}, {7,15,0,6}, {10,1,2,1}
};
static int apply(const struct field *field){
 uint8_t old;
 if(!pwn_owned_charger_read(field->reg,&old)){DBG_DIRECT("PWNCHGPOL01 read fail reg=%x",(unsigned)field->reg);return 0;}
 /* Native828d82 clears shifted mask, ORs shifted value, then truncates8bits. */
 uint8_t value=(uint8_t)(((unsigned)old&~((unsigned)field->mask<<field->shift))|
                       ((unsigned)field->value<<field->shift));
 if(!pwn_owned_charger_write(field->reg,value)){DBG_DIRECT("PWNCHGPOL01 write fail reg=%x val=%x",(unsigned)field->reg,(unsigned)value);return 0;}
 return 1;
}
int pwn_owned_charger_configure(void){
 if(failed)return 0;
 failed=1;
 for(unsigned i=0;i<sizeof(normal)/sizeof(normal[0]);i++)if(!apply(normal+i))return 0;
 configured=1;failed=0;return 1;
}

int pwn_owned_charger_activate(void){
 static const struct field active={1,1,3,0};
 if(failed||!configured)return 0;
 failed=1;if(!apply(&active))return 0;failed=0;return 1;
}

int pwn_owned_charger_power_lost(void){
 if(!pwn_owned_charger_configure())return 0;
 failed=1;if(!apply(normal+16))return 0;failed=0;return 1;
}
