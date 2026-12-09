/* IO3/flags1 match stock17 initialization; the HAL remains unbound. */
#include "security_ports.h"
unsigned sec_port_level(unsigned conn){uint8_t level=0;return sec_hal_get_level(conn,&level)==0?level:0;}
int sec_port_identity(unsigned conn,uint8_t out[7]){
    return sec_hal_resolved_identity(conn,out)&&out[6]<=1&&(!out[6]||(out[5]>>6)==3);
}
int sec_port_link_context(unsigned conn,uint8_t out[7]){
    return sec_hal_link_context(conn,out)&&out[6]<=3;
}
static int configure_pairable(int enabled){
    uint8_t zero=0,one=1,no_io=3;uint16_t requirements=0x0001;
    unsigned closed=sec_hal_gap_set(0x202,1,&zero),automatic=sec_hal_bond_set(0x213,1,&zero);
    if(closed||automatic)return 0;
    if(sec_hal_gap_set(0x203,2,&requirements)||sec_hal_gap_set(0x204,1,&no_io)||
       sec_hal_gap_set(0x205,1,&zero)||sec_hal_bond_set(0x212,1,&zero)||
       sec_hal_bond_set(0x214,2,&requirements))return 0;
    return !enabled||sec_hal_gap_set(0x202,1,&one)==0;
}
int sec_port_boot_config(void){return configure_pairable(0);}
const struct pair_ports *sec_pairing_ports(void){
    static const struct pair_ports ports={configure_pairable,sec_port_apply_pairable};return &ports;
}
void sec_port_pair_reply(unsigned conn,unsigned event,int accept){
    if(event>=6&&event<=10)(void)sec_hal_pair_reply(conn,event,event==10&&accept?1:2);
}
