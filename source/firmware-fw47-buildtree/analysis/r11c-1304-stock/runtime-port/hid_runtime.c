extern void __aeabi_memclr(void *,__SIZE_TYPE__);
/* R11C port of the shared runtime. No ROM addresses; control state belongs to app IO. */
#include "hid_runtime.h"
#include <stddef.h>
#include "trace.h"
#if PWNRING_FAILURE_SITE_DIAGNOSTIC
#include "owned_ble.h"
#endif
#define PRIVATE_COOKIE 0x50574e31u
static uint8_t hid_fault_applied;
#define runtime_connection runtime_connection()
#define link_state runtime_link()
#define brightness_on runtime_brightness_on()
#define brightness_off runtime_brightness_off()
struct orbit_runtime *orbit_runtime_state(void){
    struct runtime_anchor *a=runtime_anchor_port();
    return a&&a->cookie==PRIVATE_COOKIE&&a->state&&!((uintptr_t)a->state&3)?a->state:NULL;
}
struct orbit_keyboard_state *orbit_keyboard_state(void){struct orbit_runtime *s=orbit_runtime_state();return s&&(!s->timer_attempted||s->operational)?&s->keyboard:NULL;}
int orbit_runtime_owner(unsigned c){struct orbit_runtime *s=orbit_runtime_state();return s&&s->connection_valid&&s->epoch==runtime_current_epoch()&&link_state==2&&c==runtime_connection&&sec_role(&s->security,c)==SEC_OWNER;}
int orbit_runtime_active(void){struct orbit_runtime *s=orbit_runtime_state();return s&&(s->hid.mode||s->hid.neutral||s->hid.running||s->auto_stage);}
int orbit_keyboard_authorized(uint8_t c){
    struct orbit_runtime *s=orbit_runtime_state();
    if(!s||!s->operational||!s->connection_valid||s->epoch!=runtime_current_epoch()||(!s->hid.mode&&!s->hid.neutral))return 0;
    if(s->hid.mode){
        if(!sec_hid_pairable(&s->security)||(s->target==2&&s->owner_departing))return 0;
        return sec_guest_hid_authorized(&s->security,c);
    }
    /* EXIT may release only a neutral report to this same authenticated link. */
    return s->hid.neutral&&sec_guest_hid_authorized(&s->security,c);
}
static uint32_t now_ms(struct orbit_runtime *s){
#ifdef PWNRING_R11C_OS_MILLISECONDS
    uint32_t ms=runtime_ticks();s->clock.ticks=s->clock.millis=ms;s->clock.fraction=0;return ms;
#else
    return orbit_clock_update(&s->clock,runtime_ticks());
#endif
}
static uint8_t sum(const uint8_t *p){uint8_t n=0;for(unsigned i=0;i<15;i++)n+=p[i];return n;}
static void publish(uint8_t *p){p[15]=sum(p);runtime_notify(p);}
static void timer_tick(void *ignored){(void)ignored;(void)qring_signal_produce(RUNTIME_TICK,runtime_current_epoch(),0,0);}
uint8_t qring_hid_register(void *callback){
    struct runtime_anchor *a=runtime_anchor_port();struct orbit_runtime *s=orbit_runtime_state();
    DBG_DIRECT("PWNDIAG06 CORE anchor=%x runtime=%x",(unsigned)(uintptr_t)a,(unsigned)(uintptr_t)s);
    if(!s){
        if(!a){DBG_DIRECT("PWNDIAG06 CORE reject=no_anchor");return 255;}
        if(a->cookie||a->state){DBG_DIRECT("PWNDIAG06 CORE reject=occupied cookie=%x state=%x",(unsigned)a->cookie,(unsigned)(uintptr_t)a->state);return 255;}
        unsigned frequency=runtime_frequency();DBG_DIRECT("PWNDIAG06 CORE frequency=%x",frequency);
#ifdef PWNRING_R11C_OS_MILLISECONDS
        if(frequency!=1000)return 255;
#else
        if(frequency!=1000&&frequency!=32000&&frequency!=32768)return 255;
#endif
        s=runtime_malloc(sizeof(*s));DBG_DIRECT("PWNDIAG06 CORE allocation=%x",(unsigned)(uintptr_t)s);if(!s)return 255;
        __aeabi_memclr(s,sizeof(*s));
        uint32_t mask=runtime_irq_lock();
        if(a->cookie||a->state){runtime_irq_unlock(mask);runtime_free(s);DBG_DIRECT("PWNDIAG06 CORE reject=anchor_race");return 255;}
        a->state=s;a->cookie=PRIVATE_COOKIE;runtime_irq_unlock(mask);
        s->clock.frequency=(uint16_t)frequency;s->last_led=255;s->epoch=runtime_current_epoch();
        sec_init(&s->security);DBG_DIRECT("PWNDIAG06 CORE security boot_ok=%x",(unsigned)s->security.boot_ok);
    }
    uint8_t result=orbit_keyboard_register(callback);DBG_DIRECT("PWNDIAG06 CORE keyboard id=%x",(unsigned)result);return result;
}
static int start_runtime(struct orbit_runtime *s){
    if(!s)return 0;
    if(!s->timer_attempted){s->timer_attempted=1;s->clock.ticks=runtime_ticks();if(s->clock.frequency==1000)s->clock.millis=s->clock.ticks;s->operational=(uint8_t)runtime_timer_start(&s->timer,timer_tick,20);}
    return s->operational;
}
static void disarm_auto(struct orbit_runtime *s){s->auto_stage=AUTO_NONE;s->auto_epoch=s->auto_generation=0;}
static void exit_mode(struct orbit_runtime *s){
    disarm_auto(s);
    int was_active=s->hid.mode||s->hid.neutral||s->hid.running;
    s->intent=s->owner_departing=0;s->upload.active=0;
    int closed=sec_leave_hid(&s->security,s->clock.millis);
    orbit_hid_exit(&s->hid);
    if(!closed&&was_active)s->hid.status=HID_ERROR;
    if(was_active){if(!orbit_device_restore_name())s->hid.status=HID_ERROR;(void)orbit_device_indicator(0);s->last_led=0;}
    if(runtime_hid_transport_inhibited()){s->hid.neutral=0;s->hid.status=HID_ERROR;}
}
static void invalidate_epoch(struct orbit_runtime *s,uint32_t latest){
    if(s->auto_stage==AUTO_NEXT&&(s->auto_epoch>UINT32_MAX-2u||latest<s->auto_epoch||latest>s->auto_epoch+2u))disarm_auto(s);
    if(s->epoch==latest)return;
    if(s->auto_stage>=AUTO_BOUND&&s->auto_stage!=AUTO_RETURN)disarm_auto(s);
    int had_connection=s->connection_valid||s->security.conn!=255;
    int keep=s->hid.mode&&s->security.hid_mode;
    s->owner_departing=s->legacy_mode=s->cached=s->connection_valid=0;s->upload.active=0;s->blocked=0;
    orbit_hid_connected(&s->hid,0);orbit_keyboard_disconnected();
    if(had_connection)sec_disconnect(&s->security);else s->security.claim=0;
    if(!keep&&(s->hid.mode||s->hid.neutral||s->hid.running))exit_mode(s);
    if(keep)s->intent=1; /* New recipient must clear neutral, reach READY and receive a fresh tap. */
    s->epoch=latest;s->policy_generation=0;
}
static int ready_keyboard(struct orbit_runtime *s){return s->keyboard.registered&&s->keyboard.subscribed&&s->keyboard.connection==runtime_connection&&link_state==2&&orbit_keyboard_authorized((uint8_t)runtime_connection);}
static void apply_hid_transport_fault(struct orbit_runtime *s){
    if(!s||!runtime_hid_transport_inhibited())return;
    disarm_auto(s);
    if(!hid_fault_applied){
        hid_fault_applied=1;
        int local=s->hid.mode||s->hid.neutral||s->hid.running;
        /* Cleanup belongs to existing local state, never to the callback's unknown origin. */
        if(local&&s->connection_valid&&s->epoch==runtime_current_epoch()&&ready_keyboard(s)){
            const uint8_t neutral[8]={0};(void)orbit_keyboard_send(neutral);
        }
        if(local)exit_mode(s);
        s->intent=s->owner_departing=s->upload.active=s->blocked=0;
        s->hid.running=s->hid.armed=s->hid.pending=s->hid.phase=0;
        for(unsigned i=0;i<8;i++)s->keyboard.last_report[i]=0;
    }
    s->hid.neutral=0;s->hid.status=HID_ERROR;
}
static void tick(struct orbit_runtime *s,uint32_t now){
    sec_tick(&s->security,now);
    if(s->hid.mode&&s->security.hid_mode&&s->security.pairing.fault){exit_mode(s);s->hid.status=HID_ERROR;}
    if(s->auto_stage==AUTO_NEXT&&s->owner_departing&&s->connection_valid&&
       s->epoch==runtime_current_epoch()&&s->security.conn==runtime_connection&&
       (uint32_t)(now-s->armed_at)>=200){
        unsigned current=runtime_connection;s->connection_valid=0;runtime_disconnect(current);return;
    }
    if(!runtime_hid_transport_inhibited()){
    int ready=ready_keyboard(s);
    if(ready!=s->hid.connected){int lost=s->hid.connected;orbit_hid_connected(&s->hid,ready);if(lost&&s->hid.mode){
        if(s->security.hid_mode)s->intent=1;else exit_mode(s);
        runtime_disconnect(runtime_connection);
    }}
    uint8_t report[8];
    if(orbit_hid_poll(&s->hid,now,report)){
        if(orbit_keyboard_send(report)){orbit_hid_sent(&s->hid,now);s->blocked=0;}
        else if(!s->blocked){s->blocked=1;s->blocked_since=now;}
        else if((uint32_t)(now-s->blocked_since)>=2000){exit_mode(s);s->hid.status=HID_ERROR;runtime_disconnect(runtime_connection);}
    }else s->blocked=0;
    if(s->intent&&s->hid.mode&&ready&&!s->hid.neutral&&orbit_hid_arm(&s->hid)){s->intent=0;s->armed_at=now;}
    if(s->auto_stage==AUTO_BOUND&&s->hid.mode&&s->hid.status==HID_READY&&!s->hid.neutral&&
       s->connection_valid&&s->epoch==s->auto_epoch&&s->security.generation==s->auto_generation&&
       s->policy_generation==s->auto_generation&&s->security.conn==runtime_connection&&
       s->auto_epoch==runtime_current_epoch()&&ready_keyboard(s)&&
       s->auto_epoch==runtime_current_epoch()&&s->security.generation==s->auto_generation){
        /* Bound execution stays marked until DONE so it can return to normal mode once. */
        if(orbit_hid_start(&s->hid,now)){s->auto_stage=AUTO_RUNNING;(void)orbit_device_execution_indicator(1,1);}
        else disarm_auto(s);
    }
    if(s->hid.status==HID_ERROR)disarm_auto(s);
    }
    int changed=s->last_status!=s->hid.status;
    if(changed){s->last_status=(uint8_t)s->hid.status;s->led_since=now;if(s->hid.status==HID_DONE)s->done_at=now;}
    if(s->auto_stage==AUTO_RUNNING&&s->hid.status==HID_DONE&&!changed&&(uint32_t)(now-s->done_at)>=400){
        unsigned current=runtime_connection;
        if(s->connection_valid&&s->security.guest_origin&&s->security.conn==current)
            (void)sec_port_forget_peer(current);
        exit_mode(s);s->auto_stage=AUTO_RETURN;
        s->auto_epoch=runtime_current_epoch();runtime_disconnect(current);return;
    }
    /* Unbound tap-led run (op4 "Another device"): DONE lingers 1.2 s (double
     * completion blink), then leaves keyboard mode and drops its own HOGP link
     * — the owner app auto-reconnects; the victim never releases anything.
     * Bound runs release earlier via the AUTO_RUNNING block above. */
    if(s->hid.mode&&s->auto_stage==AUTO_NONE&&s->hid.status==HID_DONE&&!changed&&
       (uint32_t)(now-s->done_at)>=1200){exit_mode(s);runtime_disconnect(runtime_connection);return;}
    if(!s->hid.mode&&!s->security.window)return;
    unsigned led=s->security.window?((now-s->led_since)/250&1?1:2):orbit_hid_led(s->hid.status,now-s->led_since);
    if(changed||led!=s->last_led){if(orbit_device_execution_indicator(led,s->hid.running))s->last_led=(uint8_t)led;}
}
static uint8_t glyph(uint8_t c){
    static const uint8_t table[43]={0x3f,6,0x5b,0x4f,0x66,0x6d,0x7d,7,0x7f,0x6f,0x40,0x40,0x40,0x40,0x40,0x40,0x40,0x77,0x7c,0x39,0x5e,0x79,0x71,0x3d,0x76,6,0x1e,0x40,0x38,0x40,0x54,0x3f,0x73,0x40,0x50,0x6d,0x78,0x3e,0x40,0x40,0x40,0x6e,0x5b};
    if(!c||c==' ')return 0;
    if(c>='a'&&c<='z')c-=32;
    return c>='0'&&c<='Z'?table[c-'0']:0x40;
}
static void legacy(struct orbit_runtime *s,const uint8_t *p){
    if(!orbit_runtime_owner(runtime_connection)||orbit_runtime_active())return;
    if(p[1]==0xf0){uint8_t ack[16]={0x72,0xf2,p[2],0,1,14,5};
        if(p[2]==4){if(p[3]>2)ack[3]=2;else{s->legacy_mode=p[3];ack[7]=p[3];}}
        else if(p[2]!=1)ack[3]=3;
        publish(ack);return;
    }
    if(!p[2]||p[3]!=1)return;
    uint8_t frame[16]={3,0};if(p[1]>=0x80&&p[1]<=0x82)frame[1]=p[1]-0x80;
    unsigned ended=0;for(unsigned i=0;i<5;i++){if(!p[4+i])ended=1;frame[2+i]=ended?0:glyph(p[4+i]);}
    frame[7]=0x32;frame[8]=brightness_on;frame[9]=brightness_off;runtime_display(frame,16);
}
static void status_ack(struct orbit_runtime *s,const uint8_t *p,unsigned result,uint8_t *ack){
    for(unsigned i=0;i<16;i++)ack[i]=0;
    ack[0]=0x72;ack[1]=0xf4;ack[2]=p[2];ack[3]=p[3];ack[4]=p[4];ack[5]=(uint8_t)result;
    if(s){
        ack[6]=(uint8_t)s->upload.received;ack[7]=(uint8_t)(s->upload.received>>8);ack[8]=(uint8_t)s->hid.status;
        ack[9]=(s->operational&&s->keyboard.registered?1:0)|(s->hid.length?2:0)|(s->hid.mode?4:0)|(s->keyboard.subscribed?8:0)|(orbit_keyboard_authorized(runtime_connection)?16:0)|(s->security.owner_valid?32:0)|(s->security.window?64:0)|(s->auto_stage?128:0);
        ack[10]=(uint8_t)sec_level(&s->security,runtime_connection);ack[11]=(uint8_t)sec_role(&s->security,runtime_connection);
        /* Status capability bits: HID, accessories, arm, auto-return, and reboot. */
        ack[12]=31;
    }
    ack[15]=sum(ack);
}
static unsigned enter_mode(struct orbit_runtime *s,unsigned target,uint32_t now){
    if((target!=1&&target!=2)||s->upload.active)return 2;
    if(!orbit_hid_enter(&s->hid))return 3;
    if(!orbit_device_name(orbit_hid_name(&s->hid))){exit_mode(s);return 5;}
    if(!sec_enter_hid(&s->security,runtime_connection,now)){exit_mode(s);return 5;}
    s->target=target;s->intent=1;s->owner_departing=target==2;return 0;
}
static unsigned command(struct orbit_runtime *s,const uint8_t *p,uint32_t now){
    unsigned op=p[2],used=5;
    if(op==1)used=8;else if(op==2){if(p[7]>7)return 2;used=8+p[7];}else if(op==4)used=6;
    for(unsigned i=used;i<15;i++)if(p[i])return 2;
#if PWNRING_FAILURE_SITE_DIAGNOSTIC
    if(!op){pwn_owned_auth_status_diagnostics();return 0;}
#else
    if(!op)return 0;
#endif
    if(op==8){if(!sec_request_owner_claim(&s->security,runtime_connection,now))return 4;s->claim_at=now;return 0;}
    if(!orbit_runtime_owner(runtime_connection))return 4;
    if(((op>=1&&op<=4)||op==7)&&(runtime_hid_transport_inhibited()||!s->operational||!s->keyboard.registered))return 5;
    if(op>=1&&op<=3){disarm_auto(s);return orbit_upload_command(&s->upload,&s->hid,p,1);}
    if(op==4)return enter_mode(s,p[5],now);
    if(op==7){
        if(s->auto_stage||s->upload.active||s->hid.mode||s->hid.neutral||s->hid.running||
           !orbit_hid_valid(s->hid.profile,s->hid.length))return 3;
        unsigned conn=runtime_connection;uint32_t epoch=runtime_current_epoch(),generation=s->security.generation;
        if(!s->connection_valid||s->epoch!=epoch||s->security.conn!=conn)return 4;
        if(epoch>UINT32_MAX-2u)return 3;
        unsigned result=enter_mode(s,2,now);if(result)return result;
        if(!orbit_runtime_owner(conn)||s->epoch!=epoch||runtime_current_epoch()!=epoch||
           s->security.generation!=generation||s->security.conn!=conn||runtime_connection!=conn||link_state!=2){exit_mode(s);return 5;}
        s->armed_at=now;s->auto_epoch=epoch;s->auto_generation=generation;s->auto_stage=AUTO_NEXT;return 0;
    }
    if(op==9){disarm_auto(s);s->armed_at=now;return 0;}
    if(op==5){disarm_auto(s);s->intent=s->owner_departing=0;s->upload.active=0;orbit_hid_cancel(&s->hid);if(runtime_hid_transport_inhibited()){s->hid.neutral=0;s->hid.status=HID_ERROR;}(void)orbit_device_indicator(0);return 0;}
    if(op==6){exit_mode(s);return s->hid.status==HID_ERROR?5:0;}
    return 1;
}
static void consume_command(struct orbit_runtime *s,const uint8_t p[16]){
    if(!p||p[0]!=0x72||sum(p)!=p[15])return;
    if(s)sec_tick(&s->security,now_ms(s));
    if(p[1]!=0xf3){if(s)legacy(s,p);return;}
    uint8_t ack[16];unsigned result=5;
    if(!s&&p[2]==0){result=(!p[3]&&!p[4])?2:0;for(unsigned i=5;i<15;i++)if(p[i])result=2;}
    if(s){
        if(!p[3]&&!p[4])result=2;
        else {
            /* Same exact frame may be repeated only within the current link. */
            unsigned equal=s->cached;for(unsigned i=0;i<16;i++)if(s->last_request[i]!=p[i])equal=0;
            if(p[2]!=0&&p[2]!=8&&!orbit_runtime_owner(runtime_connection))result=4;
            else if(s->cached&&!equal&&p[3]==s->last_request[3]&&p[4]==s->last_request[4])result=2;
            else if(((p[2]>=1&&p[2]<=4)||p[2]==7)&&runtime_hid_transport_inhibited())result=5;
            else if(equal&&p[2]!=0&&p[2]!=8&&!runtime_hid_transport_inhibited()){runtime_notify(s->last_ack);return;}
            else result=command(s,p,now_ms(s));
        }
    }
    status_ack(s,p,result,ack);
    if(s){for(unsigned i=0;i<16;i++){s->last_request[i]=p[i];s->last_ack[i]=ack[i];}s->cached=1;}
    runtime_notify(ack);
}
static int fresh(uint32_t started,uint32_t after){return (int32_t)(started-after)>0;}
static void button(struct orbit_runtime *s,const struct runtime_event *e,uint32_t now){
    unsigned kind=e->kind==RUNTIME_SINGLE?1:2;
    if(s->hid.mode&&kind==2){exit_mode(s);return;}
    if(s->hid.mode){
        if(kind==1){
            if(s->auto_stage)return;
            if(s->operational&&s->keyboard.registered){
                if(s->hid.status==HID_DONE){if(!fresh(e->started_ms,s->done_at))return;(void)orbit_hid_arm(&s->hid);}
                else if(!fresh(e->started_ms,s->armed_at))return;
                if(orbit_hid_start(&s->hid,now))(void)orbit_device_execution_indicator(1,1);
            }
        }
        return;
    }
    if(kind==2&&e->cause==0x12){
        if(s->auto_stage==AUTO_RETURN)disarm_auto(s);
        if(s->security.claim){if(fresh(e->started_ms,s->claim_at))(void)sec_confirm_owner_physical(&s->security,now);return;}
        if(!orbit_runtime_owner(runtime_connection)||sec_owner_reconfirm_required(&s->security)){(void)sec_open_physical_window(&s->security,now);return;}
    }
    unsigned mode=link_state==2?s->legacy_mode:0;
    if(!mode){if(kind==1)runtime_stock_single(e->cause);else runtime_stock_hold(e->cause,(short)(e->data[0]|((unsigned)e->data[1]<<8)),(short)(e->data[2]|((unsigned)e->data[3]<<8)));return;}
    if(mode==2||!orbit_runtime_owner(runtime_connection))return;
    if(kind==1||(kind==2&&e->cause==0x12)){uint8_t event[16]={0x72,0xf1,1,kind==1?1:3,e->cause};publish(event);}
}
static int enqueue(struct runtime_event *event){if(runtime_enqueue_event(event))return 1;runtime_mark_queue_fault();return 0;}
int qring_command_produce(const uint8_t p[16],unsigned conn,uint32_t epoch,const uint8_t peer[7]){
    if(!p||p[0]!=0x72||sum(p)!=p[15]||conn>=255||!peer)return 0;
    struct runtime_event e={0};e.kind=RUNTIME_COMMAND;e.epoch=epoch;e.conn=(uint8_t)conn;e.peer_valid=1;
    for(unsigned i=0;i<7;i++)e.peer[i]=peer[i];for(unsigned i=0;i<16;i++)e.data[i]=p[i];return enqueue(&e);
}
int qring_gap_produce(const uint8_t p[8],uint32_t epoch,const uint8_t peer[7]){
    if(!p)return 0;
    struct runtime_event e={0};e.kind=RUNTIME_GAP;e.epoch=epoch;e.conn=p[4];e.peer_valid=peer!=NULL;
    if(peer)for(unsigned i=0;i<7;i++)e.peer[i]=peer[i];for(unsigned i=0;i<8;i++)e.data[i]=p[i];return enqueue(&e);
}
int qring_button_produce(int hold,unsigned cause,short first,short second,uint32_t epoch,uint32_t started_ms){
    struct runtime_event e={0};e.kind=hold?RUNTIME_HOLD:RUNTIME_SINGLE;e.cause=(uint8_t)cause;e.epoch=epoch;e.started_ms=started_ms;
    e.data[0]=(uint8_t)first;e.data[1]=(uint8_t)((uint16_t)first>>8);e.data[2]=(uint8_t)second;e.data[3]=(uint8_t)((uint16_t)second>>8);return enqueue(&e);
}
int qring_signal_produce(unsigned kind,uint32_t epoch,uint32_t token,int success){
    if(kind!=RUNTIME_TICK&&kind!=RUNTIME_STACK_READY&&kind!=RUNTIME_PAIR_APPLIED)return 0;
    struct runtime_event e={0};e.kind=(uint8_t)kind;e.epoch=epoch;e.started_ms=token;e.cause=(uint8_t)!!success;return enqueue(&e);
}
int qring_keyboard_produce(unsigned kind,unsigned conn,unsigned index,unsigned value,uint32_t epoch,const uint8_t peer[7]){
    if((kind!=RUNTIME_CCCD&&kind!=RUNTIME_CONTROL)||conn>=255||index>255||value>65535||!peer)return 0;
    struct runtime_event e={0};e.kind=(uint8_t)kind;e.conn=(uint8_t)conn;e.epoch=epoch;e.peer_valid=1;
    e.data[0]=(uint8_t)index;e.data[1]=(uint8_t)value;e.data[2]=(uint8_t)(value>>8);
    for(unsigned i=0;i<7;i++)e.peer[i]=peer[i];return enqueue(&e);
}
static int peer_matches(const struct runtime_event *e,int app_ready){
    if(!e->peer_valid||e->epoch!=runtime_current_epoch()||(app_ready&&(e->conn!=runtime_connection||link_state!=2)))return 0;
    uint8_t actual[7];if(!sec_port_link_context(e->conn,actual))return 0;
    for(unsigned i=0;i<7;i++)if(actual[i]!=e->peer[i])return 0;
    return e->epoch==runtime_current_epoch();
}
void qring_runtime_dispatch(const struct runtime_event *e){
    if(!e)return;
    struct orbit_runtime *s=orbit_runtime_state();uint32_t latest=runtime_current_epoch();
    if(s){invalidate_epoch(s,latest);(void)start_runtime(s);apply_hid_transport_fault(s);}
    if(e->kind==RUNTIME_FAULT){(void)runtime_take_queue_fault();if(s){exit_mode(s);s->hid.status=HID_ERROR;}return;}
    if(e->kind==RUNTIME_STACK_READY){if(s)sec_stack_ready(&s->security);return;}
    if(e->kind==RUNTIME_PAIR_APPLIED){if(s)sec_pairing_applied(&s->security,e->started_ms,e->cause,now_ms(s));return;}
    if(s&&s->hid.mode&&e->kind==RUNTIME_HOLD){unsigned current=runtime_connection;exit_mode(s);runtime_disconnect(current);return;}
    if(e->epoch!=latest)return;
    if(s&&runtime_take_queue_fault()){exit_mode(s);s->hid.status=HID_ERROR;if(e->kind!=RUNTIME_COMMAND||e->data[2]!=0)return;}
    uint32_t now=s?now_ms(s):0;
    if(e->kind==RUNTIME_GAP){
        unsigned event=e->data[2]|((unsigned)e->data[3]<<8);
        if(s&&event==2&&e->data[5]==2){
            if(e->cause>1||!peer_matches(e,0))return;
            /* Native CONNECT updates APP state/ID; validate its result before committing. */
            runtime_stock_gap(e->data);
            if(!peer_matches(e,1))return;
            if(s->auto_stage==AUTO_RETURN){
                if(sec_owner_identity_matches(&s->security,e->conn))disarm_auto(s);
                else{s->auto_epoch=e->epoch;runtime_disconnect(e->conn);return;}
            }
            if(s->auto_stage==AUTO_NEXT&&e->epoch==s->auto_epoch+2u&&sec_owner_identity_matches(&s->security,e->conn)){
                s->auto_epoch=e->epoch;s->auto_generation=s->security.generation;runtime_disconnect(e->conn);return;
            }
            sec_connect_origin(&s->security,e->conn,e->cause);s->policy_generation=s->security.generation;
            if(!peer_matches(e,1)){sec_disconnect(&s->security);invalidate_epoch(s,runtime_current_epoch());return;}
            s->connection_valid=1;
            if(s->auto_stage==AUTO_NEXT&&e->epoch==s->auto_epoch+2u){
                if(!s->hid.mode||!s->security.hid_mode||s->security.conn!=e->conn||s->security.generation==s->auto_generation)disarm_auto(s);
                else{s->auto_epoch=e->epoch;s->auto_generation=s->security.generation;s->auto_stage=AUTO_BOUND;}
            }
            return;
        }else if(s&&event>=5&&event<=10){
            if(!s->connection_valid||e->conn!=s->security.conn||!peer_matches(e,1))return;
            /* An explicitly checked external epoch maps to the generation saved at CONNECT. */
#if PWNRING_FAILURE_SITE_DIAGNOSTIC
            uint32_t supplied=s->policy_generation,before_generation=s->security.generation;
            unsigned before_bits=(s->security.auth_requested?1u:0u)|(s->security.auth_complete?2u:0u);
            int consumed=sec_gap(&s->security,e->data,supplied,now);
            unsigned after_bits=(s->security.auth_requested?1u:0u)|(s->security.auth_complete?2u:0u);
            pwn_owned_auth_policy_note(e->conn,latest,event,e->data[5],e->data[6]|((unsigned)e->data[7]<<8),supplied,before_generation,s->security.generation,before_bits,after_bits,(unsigned)consumed);
#else
            int consumed=sec_gap(&s->security,e->data,s->policy_generation,now);
#endif
            if(event==5&&e->data[5]==1&&(e->data[6]||e->data[7])&&s->auto_stage==AUTO_BOUND&&s->hid.mode){
                s->auto_epoch=latest;s->auto_generation=s->security.generation;s->auto_stage=AUTO_NEXT;
            }
            if(consumed)return;
        }else if(!s&&event>=6&&event<=10){sec_port_pair_reply(e->conn,event,0);return;}
        runtime_stock_gap(e->data);return;
    }
    if(e->kind==RUNTIME_COMMAND){
        if(!peer_matches(e,1))return;
        if(e->data[1]==0xf3&&e->data[2]!=0&&(!s||!s->connection_valid))return;
        consume_command(s,e->data);return;
    }
    if(e->kind==RUNTIME_CCCD||e->kind==RUNTIME_CONTROL){
        if(s&&s->connection_valid&&peer_matches(e,1))orbit_keyboard_event(e->kind,e->conn,e->data[0],e->data[1]|((unsigned)e->data[2]<<8));
        return;
    }
    if(!s){
        if(e->kind==RUNTIME_SINGLE)runtime_stock_single(e->cause);
        else if(e->kind==RUNTIME_HOLD)runtime_stock_hold(e->cause,(short)(e->data[0]|((unsigned)e->data[1]<<8)),(short)(e->data[2]|((unsigned)e->data[3]<<8)));
        return;
    }
    if(s->operational)tick(s,now);else sec_tick(&s->security,now);
    if(e->kind==RUNTIME_SINGLE||e->kind==RUNTIME_HOLD)button(s,e,now);
}
uint32_t pwn_uart_write(uint8_t c,uint8_t service,uint16_t index,uint32_t type,uint16_t n,uint8_t *p,runtime_post_cb *post,uint32_t epoch,const uint8_t peer[7]){
    if(index==2&&p&&n==16&&p[0]==0x72){if(type>1||sum(p)!=p[15])return 0x40d;return qring_command_produce(p,c,epoch,peer)?0:0x411;}
    return runtime_stock_uart(c,service,index,type,n,p,post);
}
uint32_t pwn_ota_write(uint8_t c,uint8_t service,uint16_t index,uint32_t type,uint16_t n,uint8_t *p,runtime_post_cb *post){
    return runtime_stock_ota(c,service,index,type,n,p,post);
}
