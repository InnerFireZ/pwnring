/* Derived from the corrected next-ring1.02.03 policy. No display or ROM bindings. */
#include "security_policy.h"
static void copy7(uint8_t *a,const uint8_t *b){for(unsigned i=0;i<7;i++)a[i]=b[i];}
static int equal7(const uint8_t *a,const uint8_t *b){for(unsigned i=0;i<7;i++)if(a[i]!=b[i])return 0;return 1;}
static int encrypted(unsigned level){return level==4||level==5||level==7||level==8;}
static int context_matches(const struct sec_state *s){
    uint8_t link[7];return s->link_valid&&s->conn!=255&&sec_port_link_context(s->conn,link)&&equal7(s->link_context,link);
}
static int known_peer(const struct sec_state *s,unsigned conn){
    uint8_t id[7];return (s->owner_valid||s->host_valid)&&sec_port_identity(conn,id)&&
        ((s->owner_valid&&equal7(s->owner,id))||(s->host_valid&&equal7(s->host,id)));
}
static void close_window(struct sec_state *s,uint32_t now){
    s->window=s->enrolling=s->claim=s->auth_requested=0;
    if(s->stack_ready)(void)pair_request(&s->pairing,sec_pairing_ports(),0,now);
}
static void sync_window(struct sec_state *s,uint32_t now){
    if(!pair_is_open(&s->pairing)){s->window=s->enrolling=s->claim=0;return;}
    s->window=1;s->until=s->pairing.expires;
    if(s->conn!=255&&context_matches(s)&&known_peer(s,s->conn)&&!s->auth_complete&&!s->auth_requested){
        s->auth_requested=1;if(!sec_port_authenticate(s->conn))close_window(s,now);
    }
}
void sec_init(struct sec_state *s){
    uint8_t *p=(uint8_t *)s;for(unsigned i=0;i<sizeof(*s);i++)p[i]=0;
    s->conn=255;pair_init(&s->pairing);s->boot_ok=(uint8_t)!!sec_port_boot_config();
}
void sec_stack_ready(struct sec_state *s){s->stack_ready=s->boot_ok;}
void sec_connect(struct sec_state *s,unsigned conn){
    s->conn=255;s->claim=s->enrolling=s->auth_complete=s->auth_requested=s->link_valid=0;
    if(s->generation==UINT32_MAX||conn>=255)return;
    ++s->generation;s->conn=(uint8_t)conn;s->link_valid=(uint8_t)!!sec_port_link_context(conn,s->link_context);
    if(!s->stack_ready)return;
    if(s->window)sync_window(s,s->last_now);
    else if(context_matches(s)&&known_peer(s,conn)){
        s->auth_requested=1;if(!sec_port_authenticate(conn))s->auth_requested=0;
    }
}
void sec_disconnect(struct sec_state *s){
    if(s->generation!=UINT32_MAX)++s->generation;
    s->conn=255;s->claim=s->auth_complete=s->link_valid=0;close_window(s,s->last_now);
}
unsigned sec_level(const struct sec_state *s,unsigned conn){
    return s->auth_complete&&s->conn==conn&&conn!=255&&context_matches(s)?sec_port_level(conn):0;
}
static int peer(const struct sec_state *s,unsigned conn,uint8_t out[7]){
    return encrypted(sec_level(s,conn))&&sec_port_identity(conn,out)&&out[6]<=1;
}
unsigned sec_role(const struct sec_state *s,unsigned conn){
    uint8_t id[7];if(!peer(s,conn,id))return SEC_NONE;
    if(s->owner_valid&&equal7(s->owner,id))return SEC_OWNER;
    if(s->host_valid&&equal7(s->host,id))return SEC_HOST;
    return SEC_NONE;
}
int sec_open_physical_window(struct sec_state *s,uint32_t now){
    if(!s->stack_ready)return 0;
    s->last_now=now;s->claim=s->enrolling=0;
    if(s->conn==255||!known_peer(s,s->conn))s->auth_requested=0;
    int accepted=pair_request(&s->pairing,sec_pairing_ports(),1,now);sync_window(s,now);return accepted;
}
void sec_pairing_applied(struct sec_state *s,uint32_t token,int success,uint32_t now){
    s->last_now=now;pair_complete(&s->pairing,sec_pairing_ports(),token,success,now);sync_window(s,now);
}
void sec_tick(struct sec_state *s,uint32_t now){
    s->last_now=now;
    if(s->claim&&(int32_t)(now-s->claim_until)>=0)s->claim=0;
    if(s->stack_ready){pair_tick(&s->pairing,sec_pairing_ports(),now);sync_window(s,now);}
}
int sec_request_owner_claim(struct sec_state *s,unsigned conn,uint32_t now){
    sec_tick(s,now);uint8_t id[7];s->claim=0;
    if(!s->window||!pair_is_open(&s->pairing)||!peer(s,conn,id)||(s->owner_valid&&!equal7(s->owner,id)))return 0;
    copy7(s->claim_identity,id);s->claim_generation=s->generation;s->claim_until=s->until;s->claim=1;return 1;
}
int sec_confirm_owner_physical(struct sec_state *s,uint32_t now){
    sec_tick(s,now);uint8_t id[7];int pending=s->claim&&s->claim_generation==s->generation;s->claim=0;
    if(!pending||!s->window||!pair_is_open(&s->pairing)||!peer(s,s->conn,id)||!equal7(s->claim_identity,id)||
       (s->owner_valid&&!equal7(s->owner,id)))return 0;
    copy7(s->owner,id);s->owner_valid=1;close_window(s,now);return 1;
}
int sec_gap(struct sec_state *s,const uint8_t msg[8],uint32_t event_generation,uint32_t now){
    unsigned event=msg[2]|((unsigned)msg[3]<<8),conn=msg[4];sec_tick(s,now);
    if(event<5||event>10)return 0;
    if(!s->stack_ready||conn!=s->conn||event_generation!=s->generation)return event>=6;
    if(event==5){
        if(msg[5]==0){s->auth_complete=s->claim=0;return 0;}
        if(msg[5]!=1)return 0;
        int success=!msg[6]&&!msg[7];
        if(!success){s->auth_complete=s->claim=0;close_window(s,now);return 0;}
        if(s->auth_requested){
            success=context_matches(s)&&(!s->enrolling||s->enroll_generation==s->generation);
            s->auth_complete=(uint8_t)(success&&encrypted(sec_port_level(conn)));
            if(!s->auth_complete){close_window(s,now);return 0;}
        }
        uint8_t id[7];
        if(s->claim&&(s->claim_generation!=s->generation||!peer(s,conn,id)||!equal7(s->claim_identity,id)))s->claim=0;
        if(s->auth_complete&&s->window&&s->enrolling&&s->owner_valid&&peer(s,conn,id)&&!equal7(s->owner,id)){
            copy7(s->host,id);s->host_valid=1;close_window(s,now);
        }
        s->enrolling=0;return 0;
    }
    int accept=event==10&&s->window&&pair_is_open(&s->pairing)&&!s->enrolling&&context_matches(s);
    s->enrolling=(uint8_t)accept;
    if(accept){s->enroll_generation=s->generation;s->auth_requested=1;}
    else {s->claim=s->auth_complete=0;close_window(s,now);}
    sec_port_pair_reply(conn,event,accept);return 1;
}
