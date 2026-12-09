#include "security_policy.h"
static void copy7(uint8_t *a,const uint8_t *b){for(unsigned i=0;i<7;i++)a[i]=b[i];}
static int equal7(const uint8_t *a,const uint8_t *b){for(unsigned i=0;i<7;i++)if(a[i]!=b[i])return 0;return 1;}
static void close_window(struct sec_state *s){s->window=0;s->enrolling=0;(void)sec_port_pairable(0);}
void sec_init(struct sec_state *s){uint8_t *p=(uint8_t *)s;for(unsigned i=0;i<sizeof(*s);i++)p[i]=0;s->conn=255;close_window(s);}
void sec_connect(struct sec_state *s,unsigned conn){++s->generation;s->claim=0;s->enrolling=0;s->auth_valid=0;s->conn=(uint8_t)conn;}
void sec_disconnect(struct sec_state *s){++s->generation;s->conn=255;s->claim=0;s->auth_valid=0;close_window(s);}
unsigned sec_level(const struct sec_state *s,unsigned conn){return s->auth_valid && s->conn==conn && conn!=255?sec_port_level(conn):0;}
static int peer(const struct sec_state *s,unsigned conn,uint8_t out[7]){
    unsigned level=sec_level(s,conn);
    return (level==5 || level==8) && sec_port_identity(conn,out) && out[6]<=1;
}
unsigned sec_role(const struct sec_state *s,unsigned conn){
    uint8_t id[7];if(!peer(s,conn,id))return SEC_NONE;
    if(s->owner_valid && equal7(s->owner,id))return SEC_OWNER;
    if(s->host_valid && equal7(s->host,id))return SEC_HOST;
    return SEC_NONE;
}
int sec_open_physical_window(struct sec_state *s,uint32_t now){
    close_window(s);s->claim=0;
    if(!sec_port_pairable(1))return 0;
    s->until=now+60000;s->window=1;return 1;
}
void sec_tick(struct sec_state *s,uint32_t now){
    if(s->claim && (int32_t)(now-s->claim_until)>=0)s->claim=0;
    if(s->window && (int32_t)(now-s->until)>=0){
        close_window(s);
        if(s->conn!=255 && sec_role(s,s->conn)==SEC_NONE)sec_port_disconnect(s->conn);
    }
}
int sec_request_owner_claim(struct sec_state *s,unsigned conn,uint32_t now){
    uint8_t id[7];s->claim=0;
    if(!peer(s,conn,id) || (s->owner_valid && !equal7(s->owner,id)))return 0;
    s->claim_generation=s->generation;s->claim_until=now+60000;s->claim=1;return 1;
}
int sec_confirm_owner_physical(struct sec_state *s,uint32_t now){
    sec_tick(s,now);
    uint8_t id[7];int pending=s->claim && s->claim_generation==s->generation;s->claim=0;
    if(!pending || !peer(s,s->conn,id) || (s->owner_valid && !equal7(s->owner,id)))return 0;
    copy7(s->owner,id);s->owner_valid=1;close_window(s);return 1;
}
int sec_gap(struct sec_state *s,const uint8_t msg[8],uint32_t now){
    unsigned event=msg[2]|((unsigned)msg[3]<<8),conn=msg[4];sec_tick(s,now);
    if(event==2){if(msg[5]==0)sec_disconnect(s);else if(msg[5]==2)sec_connect(s,conn);}
    else if(event==5){
        uint8_t id[7];
        if(conn==s->conn)s->auth_valid=msg[5]==1 && !msg[6] && !msg[7];
        if(msg[5]==1 && !msg[6] && !msg[7] && s->window && s->enrolling && s->owner_valid && peer(s,conn,id) && !equal7(s->owner,id)){
            copy7(s->host,id);s->host_valid=1;close_window(s);
        }
        if(msg[5]==1){s->enrolling=0;if(msg[6] || msg[7])s->claim=0;}
    } else if(event>=6 && event<=10){
        int accept=event==6 && s->window && s->conn==conn && sec_port_display_passkey(conn);
        s->enrolling=accept?1:0;sec_port_pair_reply(conn,event,accept);return 1;
    }
    return 0;
}
