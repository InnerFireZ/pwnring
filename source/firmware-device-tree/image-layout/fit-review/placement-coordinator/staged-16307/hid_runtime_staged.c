extern void __aeabi_memclr(void *,__SIZE_TYPE__);
/* R11C port of the shared runtime. No ROM addresses; control state belongs to app IO. */
#include "hid_runtime.h"
#include "placement_bridge.h"
#include <stddef.h>
#define PRIVATE_COOKIE 0x50574e31u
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
int orbit_runtime_active(void){struct orbit_runtime *s=orbit_runtime_state();return s&&(s->hid.mode||s->hid.neutral||s->hid.running);}
int orbit_keyboard_authorized(uint8_t c){
    struct orbit_runtime *s=orbit_runtime_state();
    if(!s||!s->operational||!s->connection_valid||s->epoch!=runtime_current_epoch()||(!s->hid.mode&&!s->hid.neutral))return 0;
    unsigned role=sec_role(&s->security,c);return s->target==1?role==SEC_OWNER:s->target==2&&role==SEC_HOST;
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
    if(!s){
        if(!a||a->cookie||a->state)return 255;
        unsigned frequency=runtime_frequency();
#ifdef PWNRING_R11C_OS_MILLISECONDS
        if(frequency!=1000)return 255;
#else
        if(frequency!=1000&&frequency!=32000&&frequency!=32768)return 255;
#endif
        s=runtime_malloc(sizeof(*s));if(!s)return 255;
        __aeabi_memclr(s,sizeof(*s));
        uint32_t mask=runtime_irq_lock();
        if(a->cookie||a->state){runtime_irq_unlock(mask);runtime_free(s);return 255;}
        a->state=s;a->cookie=PRIVATE_COOKIE;runtime_irq_unlock(mask);
        s->clock.frequency=(uint16_t)frequency;s->last_led=255;s->epoch=runtime_current_epoch();
        sec_init(&s->security);
    }
    return orbit_keyboard_register(callback);
}
static int start_runtime(struct orbit_runtime *s){
    if(!s)return 0;
    if(!s->timer_attempted){s->timer_attempted=1;s->clock.ticks=runtime_ticks();if(s->clock.frequency==1000)s->clock.millis=s->clock.ticks;s->operational=(uint8_t)runtime_timer_start(&s->timer,timer_tick,20);}
    return s->operational;
}
static void exit_mode(struct orbit_runtime *s){
    pwn_placement_preempt(s);
    int was_active=s->hid.mode||s->hid.neutral||s->hid.running;
    s->intent=s->owner_departing=0;s->upload.active=0;
    s->security.window=s->security.enrolling=s->security.claim=s->security.auth_requested=0;
    if(s->security.stack_ready)(void)pair_request(&s->security.pairing,sec_pairing_ports(),0,s->clock.millis);
    orbit_hid_exit(&s->hid);
    if(was_active){if(!orbit_device_restore_name())s->hid.status=HID_ERROR;(void)orbit_device_indicator(0);s->last_led=0;}
}
static void invalidate_epoch(struct orbit_runtime *s,uint32_t latest){
    if(s->epoch==latest)return;
    pwn_placement_invalidate(s);
    int had_connection=s->connection_valid||s->security.conn!=255;
    int keep=s->target==2&&s->intent&&s->hid.mode&&(s->owner_departing||!had_connection);
    s->owner_departing=s->legacy_mode=s->cached=s->connection_valid=0;s->upload.active=0;s->blocked=0;
    orbit_hid_connected(&s->hid,0);orbit_keyboard_disconnected();
    if(had_connection)sec_disconnect(&s->security);else s->security.claim=0;
    if(!keep&&(s->hid.mode||s->hid.neutral||s->hid.running))exit_mode(s);
    s->epoch=latest;s->policy_generation=0;
}
static int ready_keyboard(struct orbit_runtime *s){return s->keyboard.registered&&s->keyboard.subscribed&&s->keyboard.connection==runtime_connection&&link_state==2&&orbit_keyboard_authorized((uint8_t)runtime_connection);}
static void tick(struct orbit_runtime *s,uint32_t now){
    sec_tick(&s->security,now);
    int ready=ready_keyboard(s);
    if(ready!=s->hid.connected){int lost=s->hid.connected;orbit_hid_connected(&s->hid,ready);if(lost&&s->hid.mode){exit_mode(s);runtime_disconnect(runtime_connection);}}
    uint8_t report[8];
    if(orbit_hid_poll(&s->hid,now,report)){
        if(orbit_keyboard_send(report)){orbit_hid_sent(&s->hid,now);s->blocked=0;}
        else if(!s->blocked){s->blocked=1;s->blocked_since=now;}
        else if((uint32_t)(now-s->blocked_since)>=2000){exit_mode(s);s->hid.status=HID_ERROR;runtime_disconnect(runtime_connection);}
    }else s->blocked=0;
    if(s->intent&&s->hid.mode&&ready&&!s->hid.neutral&&orbit_hid_arm(&s->hid)){s->intent=0;s->armed_at=now;}
    int changed=s->last_status!=s->hid.status;
    if(changed){s->last_status=(uint8_t)s->hid.status;s->led_since=now;if(s->hid.status==HID_DONE)s->done_at=now;}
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
    frame[7]=0x32;frame[8]=brightness_on;frame[9]=brightness_off;pwn_placement_invalidate(s);runtime_display(frame,16);
}
static void status_ack(struct orbit_runtime *s,const uint8_t *p,unsigned result,uint8_t *ack){
    for(unsigned i=0;i<16;i++)ack[i]=0;
    ack[0]=0x72;ack[1]=0xf4;ack[2]=p[2];ack[3]=p[3];ack[4]=p[4];ack[5]=(uint8_t)result;
    if(s){
        ack[6]=(uint8_t)s->upload.received;ack[7]=(uint8_t)(s->upload.received>>8);ack[8]=(uint8_t)s->hid.status;
        ack[9]=(s->operational&&s->keyboard.registered?1:0)|(s->hid.length?2:0)|(s->hid.mode?4:0)|(s->keyboard.subscribed?8:0)|(orbit_keyboard_authorized(runtime_connection)?16:0)|(s->security.owner_valid?32:0)|(s->security.window?64:0);
        ack[10]=(uint8_t)sec_level(&s->security,runtime_connection);ack[11]=(uint8_t)sec_role(&s->security,runtime_connection);
    }
    ack[15]=sum(ack);
}
static unsigned command(struct orbit_runtime *s,const uint8_t *p,uint32_t now){
    unsigned op=p[2],used=5;
    if(op==1)used=8;else if(op==2){if(p[7]>7)return 2;used=8+p[7];}else if(op==4)used=6;else if(op==9)used=12;
    for(unsigned i=used;i<15;i++)if(p[i])return 2;
    if(!op)return 0;
    if(op==8){if(!sec_request_owner_claim(&s->security,runtime_connection,now))return 4;s->claim_at=now;return 0;}
    if(!orbit_runtime_owner(runtime_connection))return 4;
    if(op==9)return pwn_placement_request(s,p,now);
    if(op>=1&&op<=4&&(!s->operational||!s->keyboard.registered))return 5;
    if(op==1||op==4||op==5||op==6)pwn_placement_preempt(s);
    if(op>=1&&op<=3)return orbit_upload_command(&s->upload,&s->hid,p,1);
    if(op==4){
        if((p[5]!=1&&p[5]!=2)||s->upload.active)return 2;
        if(!orbit_hid_enter(&s->hid))return 3;
        if(!orbit_device_name(orbit_hid_name(&s->hid))){exit_mode(s);return 5;}
        s->target=p[5];s->intent=1;s->owner_departing=p[5]==2;return 0;
    }
    if(op==5){s->intent=s->owner_departing=0;s->upload.active=0;orbit_hid_cancel(&s->hid);(void)orbit_device_indicator(0);return 0;}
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
            else if(equal&&p[2]!=0&&p[2]!=8){runtime_notify(s->last_ack);return;}
            else if(s->cached&&!equal&&p[3]==s->last_request[3]&&p[4]==s->last_request[4])result=2;
            else result=command(s,p,now_ms(s));
        }
    }
    status_ack(s,p,result,ack);
    if(s){for(unsigned i=0;i<16;i++){s->last_request[i]=p[i];s->last_ack[i]=ack[i];}s->cached=1;}
    runtime_notify(ack);
}
static int fresh(uint32_t started,uint32_t after){return (int32_t)(started-after)>0;}
static void button(struct orbit_runtime *s,const struct runtime_event *e,uint32_t now){
    pwn_placement_preempt(s);
    unsigned kind=e->kind==RUNTIME_SINGLE?1:2;
    if(s->hid.mode&&kind==2){exit_mode(s);return;}
    if(s->hid.mode){
        if(kind==1){
            if(s->target==2&&s->intent&&!s->owner_departing&&s->security.conn==255)(void)sec_open_physical_window(&s->security,now);
            else if(s->operational&&s->keyboard.registered){
                if(s->hid.status==HID_DONE){if(!fresh(e->started_ms,s->done_at))return;(void)orbit_hid_arm(&s->hid);}
                else if(!fresh(e->started_ms,s->armed_at))return;
                if(orbit_hid_start(&s->hid,now))(void)orbit_device_execution_indicator(1,1);
            }
        }
        return;
    }
    if(kind==2&&e->cause==0x12){
        if(s->security.claim){if(fresh(e->started_ms,s->claim_at))(void)sec_confirm_owner_physical(&s->security,now);return;}
        if(!s->security.owner_valid){(void)sec_open_physical_window(&s->security,now);return;}
    }
    unsigned mode=link_state==2?s->legacy_mode:0;
    if(!mode){pwn_placement_invalidate(s);if(kind==1)runtime_stock_single(e->cause);else runtime_stock_hold(e->cause,(short)(e->data[0]|((unsigned)e->data[1]<<8)),(short)(e->data[2]|((unsigned)e->data[3]<<8)));return;}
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
static void staged_dispatch_body(const struct runtime_event *e){
    if(!e)return;
    struct orbit_runtime *s=orbit_runtime_state();uint32_t latest=runtime_current_epoch();
    if(s){invalidate_epoch(s,latest);(void)start_runtime(s);}
    if(e->kind==RUNTIME_FAULT){(void)runtime_take_queue_fault();if(s){exit_mode(s);s->hid.status=HID_ERROR;}return;}
    if(e->kind==RUNTIME_STACK_READY){if(s)sec_stack_ready(&s->security);return;}
    if(e->kind==RUNTIME_PAIR_APPLIED){if(s)sec_pairing_applied(&s->security,e->started_ms,e->cause,now_ms(s));return;}
    if(s&&s->hid.mode&&e->kind==RUNTIME_HOLD){exit_mode(s);return;}
    if(e->epoch!=latest)return;
    if(s&&runtime_take_queue_fault()){exit_mode(s);s->hid.status=HID_ERROR;if(e->kind!=RUNTIME_COMMAND||e->data[2]!=0)return;}
    uint32_t now=s?now_ms(s):0;
    if(e->kind==RUNTIME_GAP){
        unsigned event=e->data[2]|((unsigned)e->data[3]<<8);
        if(s&&event==2&&e->data[5]==2){
            if(!peer_matches(e,0))return;
            /* Native CONNECT updates APP state/ID; validate its result before committing. */
            runtime_stock_gap(e->data);
            if(!peer_matches(e,1))return;
            sec_connect(&s->security,e->conn);s->policy_generation=s->security.generation;
            if(!peer_matches(e,1)){sec_disconnect(&s->security);invalidate_epoch(s,runtime_current_epoch());return;}
            s->connection_valid=1;return;
        }else if(s&&event>=5&&event<=10){
            if(!s->connection_valid||e->conn!=s->security.conn||!peer_matches(e,1))return;
            /* An explicitly checked external epoch maps to the generation saved at CONNECT. */
            if(sec_gap(&s->security,e->data,s->policy_generation,now))return;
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
void qring_runtime_dispatch(const struct runtime_event *e){
    staged_dispatch_body(e);
    struct orbit_runtime *s=orbit_runtime_state();
    if(e&&s&&s->operational&&(e->kind==RUNTIME_FAULT||e->epoch==runtime_current_epoch()))pwn_placement_poll(s,s->clock.millis,0);
}
uint32_t pwn_uart_write(uint8_t c,uint8_t service,uint16_t index,uint32_t type,uint16_t n,uint8_t *p,runtime_post_cb *post,uint32_t epoch,const uint8_t peer[7]){
    if(index==2&&p&&n==16&&p[0]==0x72){if(type>1||sum(p)!=p[15])return 0x40d;return qring_command_produce(p,c,epoch,peer)?0:0x411;}
    return runtime_stock_uart(c,service,index,type,n,p,post);
}
uint32_t pwn_ota_write(uint8_t c,uint8_t service,uint16_t index,uint32_t type,uint16_t n,uint8_t *p,runtime_post_cb *post){
    return runtime_stock_ota(c,service,index,type,n,p,post);
}
