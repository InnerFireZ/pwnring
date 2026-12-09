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
int sec_hid_pairable(const struct sec_state *s){return s->boot_ok&&s->stack_ready&&s->hid_mode&&s->pairing.held&&pair_is_open(&s->pairing);}
int sec_owner_reconfirm_required(const struct sec_state *s){return s->owner_valid&&s->admin_reconfirm;}
static void close_window(struct sec_state *s,uint32_t now){
    s->window=s->enrolling=s->claim=s->auth_requested=0;
    if(s->stack_ready&&!s->hid_mode)(void)pair_request(&s->pairing,sec_pairing_ports(),0,now);
}
static void hid_authenticate(struct sec_state *s){
    /* The connecting HID host starts SMP; a simultaneous local request breaks valid hosts. */
    if(s->guest_origin||!sec_hid_pairable(s)||s->conn==255||s->auth_complete||s->auth_requested||s->enrolling||s->hid_auth_generation==s->generation||!context_matches(s))return;
    s->hid_auth_generation=s->generation;s->auth_requested=1;
    if(!sec_port_authenticate(s->conn))s->auth_requested=0;
}
static void sync_window(struct sec_state *s,uint32_t now){
    if(s->hid_mode){s->window=s->claim=0;hid_authenticate(s);return;}
    if(!pair_is_open(&s->pairing)||s->pairing.held){s->window=s->enrolling=s->claim=0;return;}
    s->window=1;s->until=s->pairing.expires;
    if(s->conn!=255&&context_matches(s)&&known_peer(s,s->conn)&&!s->auth_complete&&!s->auth_requested){
        s->auth_requested=1;if(!sec_port_authenticate(s->conn))close_window(s,now);
    }
}
static int hid_guest_started(const struct sec_state *s,unsigned conn,uint32_t generation){
    uint32_t token=s->pairing.token;
    if(!s->owner_valid||!s->guest_origin||!sec_hid_pairable(s)||conn==255||conn!=s->conn||generation!=s->generation||!context_matches(s)||
       !context_matches(s))return 0;
    return s->owner_valid&&s->guest_origin&&sec_hid_pairable(s)&&token==s->pairing.token&&
        conn==s->conn&&generation==s->generation;
}
void sec_init(struct sec_state *s){
    uint8_t *p=(uint8_t *)s;for(unsigned i=0;i<sizeof(*s);i++)p[i]=0;
    s->conn=255;pair_init(&s->pairing);s->boot_ok=(uint8_t)!!sec_port_boot_config();
}
void sec_stack_ready(struct sec_state *s){s->stack_ready=s->boot_ok;}
void sec_connect_origin(struct sec_state *s,unsigned conn,unsigned guest_origin){
    s->conn=255;s->claim=s->enrolling=s->auth_complete=s->auth_requested=s->link_valid=0;
    s->admin_generation=s->hid_auth_generation=0;s->guest_origin=(uint8_t)!!(s->hid_mode||guest_origin);
    if(guest_origin>1||s->generation==UINT32_MAX||conn>=255)return;
    ++s->generation;s->conn=(uint8_t)conn;s->link_valid=(uint8_t)!!sec_port_link_context(conn,s->link_context);
    if(!s->stack_ready)return;
    if(s->hid_mode){hid_authenticate(s);return;}
    if(s->window)sync_window(s,s->last_now);
    else if(context_matches(s)&&known_peer(s,conn)){
        s->auth_requested=1;if(!sec_port_authenticate(conn))s->auth_requested=0;
    }
}
void sec_connect(struct sec_state *s,unsigned conn){sec_connect_origin(s,conn,0);}
void sec_disconnect(struct sec_state *s){
    if(s->generation!=UINT32_MAX)++s->generation;
    s->conn=255;s->claim=s->auth_complete=s->link_valid=s->guest_origin=0;
    s->admin_generation=s->hid_auth_generation=0;close_window(s,s->last_now);
}
unsigned sec_level(const struct sec_state *s,unsigned conn){
    return s->auth_complete&&s->conn==conn&&conn!=255&&context_matches(s)?sec_port_level(conn):0;
}
static int peer(const struct sec_state *s,unsigned conn,uint8_t out[7]){
    return encrypted(sec_level(s,conn))&&sec_port_identity(conn,out)&&out[6]<=1;
}
int sec_guest_hid_authorized(const struct sec_state *s,unsigned conn){
    uint32_t generation=s->generation;uint8_t id[7];
    if(!s->guest_origin)return s->boot_ok&&s->stack_ready&&s->owner_valid&&peer(s,conn,id)&&
        generation==s->generation&&s->conn==conn&&context_matches(s);
    return s->boot_ok&&s->stack_ready&&s->owner_valid&&s->auth_complete&&encrypted(sec_port_level(conn))&&
        generation==s->generation&&s->conn==conn&&context_matches(s);
}
int sec_owner_identity_matches(const struct sec_state *s,unsigned conn){
    uint8_t id[7];return s->owner_valid&&sec_port_identity(conn,id)&&id[6]<=1&&equal7(s->owner,id);
}
unsigned sec_role(const struct sec_state *s,unsigned conn){
    uint8_t id[7];if(s->guest_origin||!peer(s,conn,id))return SEC_NONE;
    if(s->owner_valid&&equal7(s->owner,id)&&(!s->admin_reconfirm||s->admin_generation==s->generation))return SEC_OWNER;
    if(s->host_valid&&equal7(s->host,id))return SEC_HOST;
    return SEC_NONE;
}
int sec_enter_hid(struct sec_state *s,unsigned conn,uint32_t now){
    if(!s->boot_ok||!s->stack_ready||s->hid_mode||s->window||s->enrolling||s->claim||s->pairing.pending||conn==255||s->conn!=conn)return 0;
    uint32_t generation=s->generation;
    if(sec_role(s,conn)!=SEC_OWNER||generation!=s->generation||s->conn!=conn||!context_matches(s)||!sec_port_backup_owner(conn))return 0;
    /* Latch before any public pairability/SMP can replace an owner bond. */
    s->admin_reconfirm=1;s->admin_generation=generation;s->hid_auth_generation=generation;s->hid_mode=1;
    return pair_request_hid(&s->pairing,sec_pairing_ports(),1,now);
}
int sec_leave_hid(struct sec_state *s,uint32_t now){
    int was_hid=s->hid_mode,restored=!was_hid||sec_port_restore_owner();
    s->hid_mode=0;s->admin_generation=s->hid_auth_generation=0;
    s->window=s->enrolling=s->claim=s->auth_requested=0;
    return restored&&s->stack_ready&&pair_request_hid(&s->pairing,sec_pairing_ports(),0,now);
}
int sec_open_physical_window(struct sec_state *s,uint32_t now){
    if(!s->stack_ready||s->hid_mode||s->guest_origin)return 0;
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
    if(s->hid_mode||s->guest_origin||!s->window||!pair_is_open(&s->pairing))return 0;
    if(!s->auth_complete&&!s->enrolling&&!s->auth_requested){
        uint32_t generation=s->generation,token=s->pairing.token,until=s->until;uint8_t checked_id[7];
        if(!s->boot_ok||!s->stack_ready||conn!=s->conn||conn==255||!context_matches(s)||
           !encrypted(sec_port_level(conn))||!sec_port_identity(conn,id)||id[6]>1||
           !sec_port_identity(conn,checked_id)||!equal7(id,checked_id)||!context_matches(s))return 0;
        if(!s->boot_ok||!s->stack_ready||conn!=s->conn||generation!=s->generation||
           !s->window||!pair_is_open(&s->pairing)||token!=s->pairing.token||until!=s->until||
           until!=s->pairing.expires||(int32_t)(now-until)>=0||
           s->auth_complete||s->enrolling||s->auth_requested)return 0;
        /* Commit only after all live queries; this explicit claim still needs a fresh physical hold. */
        s->auth_complete=1;
    }else if(!peer(s,conn,id))return 0;
    copy7(s->claim_identity,id);s->claim_generation=s->generation;s->claim_until=s->until;s->claim=1;return 1;
}
int sec_confirm_owner_physical(struct sec_state *s,uint32_t now){
    sec_tick(s,now);uint8_t id[7];uint32_t generation=s->generation;unsigned conn=s->conn;
    int pending=s->claim&&s->claim_generation==generation;s->claim=0;
    if(!pending||s->hid_mode||s->guest_origin||!s->window||!pair_is_open(&s->pairing)||!peer(s,conn,id)||!equal7(s->claim_identity,id))return 0;
    if(generation!=s->generation||conn!=s->conn||s->hid_mode||s->guest_origin||!s->window||!pair_is_open(&s->pairing)||!context_matches(s))return 0;
    copy7(s->owner,id);s->owner_valid=1;s->admin_reconfirm=s->guest_origin=0;s->admin_generation=0;
    close_window(s,now);return 1;
}
int sec_gap(struct sec_state *s,const uint8_t msg[8],uint32_t event_generation,uint32_t now){
    unsigned event=msg[2]|((unsigned)msg[3]<<8),conn=msg[4];sec_tick(s,now);
    if(event<5||event>10)return 0;
    if(!s->stack_ready||conn!=s->conn||event_generation!=s->generation)return event>=6;
    if(event==5){
        if(msg[5]==0){
            s->auth_complete=s->claim=0;
            /* A fresh known-peer SMP attempt can follow a failed local request. */
            if(s->guest_origin){
                if(!msg[6]&&!msg[7]&&hid_guest_started(s,conn,event_generation))s->auth_requested=1;
            }else if(context_matches(s)&&known_peer(s,conn)&&event_generation==s->generation&&conn==s->conn&&context_matches(s)&&event_generation==s->generation&&conn==s->conn)s->auth_requested=1;
            return 0;
        }
        if(msg[5]!=1)return 0;
        int success=!msg[6]&&!msg[7];
        /* The stack can emit COMPLETE(status!=0) on an encrypted link (0x05EC/0x05EF/0x0505 seen); live encryption is the proof, so keep window/claim/bond alive. */
        if(!success)success=encrypted(sec_port_level(conn));
        if(!success){
            int stale_guest=s->hid_mode&&s->guest_origin&&s->auth_requested&&context_matches(s);
            s->auth_complete=s->claim=0;if(stale_guest)(void)sec_port_forget_peer(conn);close_window(s,now);return 0;
        }
        if(s->auth_requested){
            success=context_matches(s)&&(!s->enrolling||s->enroll_generation==s->generation);
            s->auth_complete=(uint8_t)(success&&encrypted(sec_port_level(conn))&&event_generation==s->generation&&conn==s->conn);
            if(!s->auth_complete){close_window(s,now);return 0;}
        }
        uint8_t id[7];
        if(s->auth_complete&&!s->hid_mode&&!s->guest_origin&&s->admin_reconfirm&&
           sec_port_identity(conn,id)&&s->owner_valid&&equal7(s->owner,id)){
            s->admin_reconfirm=0;s->admin_generation=s->generation;
        }
        if(s->claim&&(s->claim_generation!=s->generation||!peer(s,conn,id)||!equal7(s->claim_identity,id)))s->claim=0;
        if(s->auth_complete&&!s->hid_mode&&!s->guest_origin&&s->window&&s->enrolling&&s->owner_valid&&peer(s,conn,id)&&!equal7(s->owner,id)){
            copy7(s->host,id);s->host_valid=1;close_window(s,now);
        }
        s->enrolling=s->auth_requested=0;return 0;
    }
    int admitted=s->hid_mode?sec_hid_pairable(s):!s->guest_origin&&s->window&&pair_is_open(&s->pairing);
    int accept=event==10&&admitted&&!s->enrolling&&context_matches(s);
    s->enrolling=(uint8_t)accept;
    if(accept){
        if(s->hid_mode){s->guest_origin=1;s->admin_generation=0;}
        s->enroll_generation=s->generation;s->auth_requested=1;
    }
    else {s->claim=s->auth_complete=0;close_window(s,now);}
    sec_port_pair_reply(conn,event,accept);return 1;
}
