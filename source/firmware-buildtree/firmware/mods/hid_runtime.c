/* Exact RT11CR runtime. All state mutation and Bluetooth/display calls execute
 * on the application IO thread; timer/button producers only enqueue eight bytes. */
#include "hid_runtime.h"
#include <stddef.h>
#define IO_ORBIT 0x7ffeu
#ifdef ORBIT_RUNTIME_TEST
extern struct orbit_runtime *runtime_slot;
extern uint32_t runtime_ticks;
extern uint8_t runtime_conn,runtime_link,runtime_protocol,runtime_brightness_on,runtime_brightness_off;
extern void *runtime_malloc(unsigned);
extern int runtime_enqueue(const uint32_t *);
extern void runtime_notify(const uint8_t *);
extern void runtime_display(const uint8_t *,unsigned);
extern void runtime_stock_single(unsigned);
extern void runtime_stock_hold(unsigned,short,short);
extern void runtime_stock_io(uint32_t,uint32_t);
extern void runtime_stock_gap(const uint8_t *);
static uint32_t irq_lock(void){return 0;}
static void irq_unlock(uint32_t mask){(void)mask;}
#define clock_ticks runtime_ticks
#define clock_frequency 32768u
#define runtime_connection runtime_conn
#define link_state runtime_link
#define protocol_mode runtime_protocol
#define brightness_on runtime_brightness_on
#define brightness_off runtime_brightness_off
#else
#define runtime_slot (*(volatile uintptr_t *)0x209e84)
#define runtime_malloc ((void *(*)(unsigned))(uintptr_t)0x838ce9)
#define runtime_enqueue ((int (*)(const uint32_t *))(uintptr_t)0x826899)
#define runtime_notify ((void (*)(const uint8_t *))(uintptr_t)0x82df31)
#define runtime_display ((void (*)(const uint8_t *,unsigned))(uintptr_t)0x83b05f)
#define runtime_stock_single ((void (*)(unsigned))(uintptr_t)0x83b29b)
#define runtime_stock_hold ((void (*)(unsigned,short,short))(uintptr_t)0x838bb1)
#define runtime_stock_io ((void (*)(uint32_t,uint32_t))(uintptr_t)0x82cf9b)
#define runtime_stock_gap ((void (*)(const uint8_t *))(uintptr_t)0x82ce9d)
#define clock_ticks (*(volatile uint32_t *)0x40000130)
#define clock_frequency (*(volatile uint8_t *)0x2001ec?32000u:32768u)
#define runtime_connection (*(volatile uint8_t *)0x209e52)
#define link_state (*(volatile uint8_t *)0x209e51)
#define protocol_mode (*(volatile uint8_t *)0x20cd10)
#define brightness_on (*(volatile uint8_t *)0x20cd3b)
#define brightness_off (*(volatile uint8_t *)0x20cd3c)
static uint32_t irq_lock(void){uint32_t mask;__asm volatile("mrs %0, primask\ncpsid i":"=r"(mask)::"memory");return mask;}
static void irq_unlock(uint32_t mask){__asm volatile("msr primask, %0"::"r"(mask):"memory");}
#endif
struct orbit_runtime *orbit_runtime_state(void){
#ifdef ORBIT_RUNTIME_TEST
    return runtime_slot;
#else
    uintptr_t p=runtime_slot;
    if(!(p&0x80000000u))return NULL;
    p&=0x7fffffffu;
    if(!p||(p&3))return NULL;
    return (struct orbit_runtime *)p;
#endif
}
struct orbit_keyboard_state *orbit_keyboard_state(void){struct orbit_runtime *s=orbit_runtime_state();return s&&(!s->timer_attempted||s->operational)?&s->keyboard:NULL;}
int orbit_runtime_owner(unsigned c){struct orbit_runtime *s=orbit_runtime_state();return s&&link_state==2&&c==runtime_connection&&sec_role(&s->security,c)==SEC_OWNER;}
int orbit_runtime_active(void){struct orbit_runtime *s=orbit_runtime_state();return s&&(s->hid.mode||s->hid.neutral||s->hid.running);}
int orbit_keyboard_authorized(uint8_t c){
    struct orbit_runtime *s=orbit_runtime_state();if(!s||!s->operational||(!s->hid.mode&&!s->hid.neutral))return 0;
    unsigned role=sec_role(&s->security,c);return s->target==1?role==SEC_OWNER:s->target==2&&role==SEC_HOST;
}
static uint32_t now_ms(struct orbit_runtime *s){return orbit_clock_update(&s->clock,clock_ticks);}
static uint8_t sum(const uint8_t *p){uint8_t n=0;for(unsigned i=0;i<15;i++)n+=p[i];return n;}
static void publish(uint8_t *p){p[15]=sum(p);runtime_notify(p);}
static void enqueue(unsigned kind,unsigned cause,uint32_t data){
    struct orbit_runtime *s=orbit_runtime_state();if(!s)return;
    uint32_t mask=irq_lock();
    if(!kind&&s->queued_tick){irq_unlock(mask);return;}
    if(!kind)s->queued_tick=1;
    irq_unlock(mask);
    uint32_t event[2]={IO_ORBIT|((kind|(cause<<8))<<16),data};
    if(!runtime_enqueue(event)){
        mask=irq_lock();if(!kind)s->queued_tick=0;s->queue_fault=1;irq_unlock(mask);
    }
}
static void timer_tick(void *ignored){(void)ignored;enqueue(0,0,0);}
uint8_t qring_hid_register(void *callback){
    struct orbit_runtime *s=orbit_runtime_state();
    if(!s){
        if(runtime_slot)return 255; /* An unrecognized occupied slot belongs to stock code. */
        s=runtime_malloc(sizeof(*s));
        if(s){uint8_t *p=(uint8_t *)s;for(unsigned i=0;i<sizeof(*s);i++)p[i]=0;
#ifdef ORBIT_RUNTIME_TEST
            runtime_slot=s;
#else
            runtime_slot=(uintptr_t)s|0x80000000u;
#endif
            s->clock.frequency=clock_frequency;s->clock.ticks=clock_ticks;s->last_led=255;
            sec_init(&s->security);
        }
    }
    /* Timer is deferred until an application-thread entry; queues do not exist here. */
    uint8_t service=orbit_keyboard_register(callback);
    return service;
}
static int start_runtime(struct orbit_runtime *s){
    if(!s)return 0;
    if(!s->timer_attempted){
        s->timer_attempted=1;s->clock.ticks=clock_ticks;
        s->operational=(uint8_t)orbit_keyboard_timer_start(&s->timer,timer_tick,20);
    }
    return s->operational;
}
static void exit_mode(struct orbit_runtime *s){
    s->intent=s->owner_departing=s->expected_disconnect=0;s->upload.active=0;
    s->security.window=s->security.enrolling=s->security.claim=0;s->passkey_active=0;
    (void)sec_port_pairable(0);
    orbit_hid_exit(&s->hid);
    if(!orbit_device_restore_name())s->hid.status=HID_ERROR;
    (void)orbit_device_indicator(0);s->last_led=0;
}
static int ready_keyboard(struct orbit_runtime *s){
    return s->keyboard.registered&&s->keyboard.subscribed&&s->keyboard.connection==runtime_connection&&link_state==2&&protocol_mode==1&&orbit_keyboard_authorized(runtime_connection);
}
static void tick(struct orbit_runtime *s,uint32_t now){
    sec_tick(&s->security,now);
    uint32_t mask=irq_lock();unsigned fault=s->queue_fault;s->queue_fault=0;irq_unlock(mask);
    if(fault){exit_mode(s);s->hid.status=HID_ERROR;}
    int ready=ready_keyboard(s);
    if(ready!=s->hid.connected){
        int lost=s->hid.connected;orbit_hid_connected(&s->hid,ready);
        if(lost&&s->hid.mode){s->intent=0;exit_mode(s);sec_port_disconnect(runtime_connection);}
    }
    uint8_t report[8];
    if(orbit_hid_poll(&s->hid,now,report)){
        if(orbit_keyboard_send(report)){orbit_hid_sent(&s->hid,now);s->blocked=0;}
        else if(!s->blocked){s->blocked=1;s->blocked_since=now;}
        else if((uint32_t)(now-s->blocked_since)>=2000){exit_mode(s);s->hid.status=HID_ERROR;sec_port_disconnect(runtime_connection);}
    }else s->blocked=0;
    if(s->intent&&s->hid.mode&&ready&&!s->hid.neutral&&orbit_hid_arm(&s->hid))s->intent=0;
    /* One-shot run: after HID_DONE linger 1.2s (completion blink), leave
     * keyboard mode by itself — victim link drops, owner app reconnects;
     * never rely on the victim releasing the ring (2026-12-06). */
    if(s->hid.mode){
        if(s->hid.status==HID_DONE){
            if(!s->run_done_at)s->run_done_at=now;
            else if((uint32_t)(now-s->run_done_at)>=1200){s->run_done_at=0;exit_mode(s);sec_port_disconnect(runtime_connection);}
        }else s->run_done_at=0;
    }
    int status_changed=s->last_status!=s->hid.status;
    if(status_changed){s->last_status=(uint8_t)s->hid.status;s->led_since=now;}
    if(orbit_device_pairing_tick(now)||(!s->hid.mode&&!s->security.window))return;
    unsigned led=s->security.window?(orbit_divide(now-s->led_since,250)&1?1:2):orbit_hid_led(s->hid.status,now-s->led_since);
    if(status_changed||led!=s->last_led){if(orbit_device_execution_indicator(led,s->hid.running))s->last_led=(uint8_t)led;}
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
        ack[9]=(s->operational&&s->keyboard.registered?1:0)|(s->hid.length?2:0)|(s->hid.mode?4:0)|(s->keyboard.subscribed?8:0)|(orbit_keyboard_authorized(runtime_connection)?16:0)|(s->security.owner_valid?32:0)|(s->security.window?64:0);
        ack[10]=(uint8_t)sec_level(&s->security,runtime_connection);ack[11]=(uint8_t)sec_role(&s->security,runtime_connection);
    }
    ack[15]=sum(ack);
}
static unsigned command(struct orbit_runtime *s,const uint8_t *p,uint32_t now){
    unsigned op=p[2],used=5;
    if(op==1)used=8;else if(op==2){if(p[7]>7)return 2;used=8+p[7];}else if(op==4)used=6;
    for(unsigned i=used;i<15;i++)if(p[i])return 2;
    if(!op)return 0;
    if(op==8)return sec_request_owner_claim(&s->security,runtime_connection,now)?0:4;
    if(!orbit_runtime_owner(runtime_connection))return 4;
    if(op>=1&&op<=4&&(!s->operational||!s->keyboard.registered))return 5;
    if(op>=1&&op<=3)return orbit_upload_command(&s->upload,&s->hid,p,1);
    if(op==4){
        if((p[5]!=1&&p[5]!=2)||s->upload.active)return 2;
        if(!orbit_hid_enter(&s->hid))return 3;
        if(!orbit_device_name(orbit_hid_name(&s->hid))){exit_mode(s);return 5;}
        s->target=p[5];s->intent=1;s->owner_departing=p[5]==2;return 0;
    }
    if(op==5){s->intent=s->owner_departing=0;s->upload.active=0;orbit_hid_cancel(&s->hid);return 0;}
    if(op==6){exit_mode(s);return s->hid.status==HID_ERROR?5:0;}
    return 1;
}
void qring_text_handler(const uint8_t p[16]){
    if(!p||p[0]!=0x72||sum(p)!=p[15])return;
    struct orbit_runtime *s=orbit_runtime_state();(void)start_runtime(s);
    if(s){sec_tick(&s->security,now_ms(s));(void)orbit_device_pairing_tick(s->clock.millis);}
    if(p[1]!=0xf3){if(s)legacy(s,p);return;}
    uint8_t ack[16];unsigned result=5;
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
static void button(struct orbit_runtime *s,unsigned kind,unsigned cause,uint32_t data,uint32_t now){
    /* Hold is a local escape even while waiting for a host, locked or offline. */
    if(s->hid.mode&&kind==2){exit_mode(s);return;}
    if(kind==1&&s->passkey_active&&s->security.window){
        if(!s->operational)(void)orbit_device_pairing_tick(s->passkey_started+(s->passkey_active==1?1500u:0u));
        return;
    }
    if(s->hid.mode){
        if(kind==1){
            if(s->target==2&&s->intent&&!s->owner_departing&&s->security.conn==255)
                (void)sec_open_physical_window(&s->security,now);
            else if(s->operational&&s->keyboard.registered){
                if(s->hid.status==HID_DONE)(void)orbit_hid_arm(&s->hid);
                (void)orbit_hid_start(&s->hid,now);
            }
        }
        return;
    }
    if(kind==2&&cause==0x12){
        if(s->security.claim){(void)sec_confirm_owner_physical(&s->security,now);return;}
        if(!s->security.owner_valid){(void)sec_open_physical_window(&s->security,now);return;}
    }
    unsigned mode=link_state==2?s->legacy_mode:0;
    if(!mode){if(kind==1)runtime_stock_single(cause);else runtime_stock_hold(cause,(short)data,(short)(data>>16));return;}
    if(mode==2||!orbit_runtime_owner(runtime_connection))return;
    if(kind==1||(kind==2&&cause==0x12)){uint8_t event[16]={0x72,0xf1,1,kind==1?1:3,(uint8_t)cause};publish(event);}
}
void qring_button_single(unsigned cause){struct orbit_runtime *s=orbit_runtime_state();if(!s){runtime_stock_single(cause);return;}enqueue(1,cause,0);}
void qring_button_hold(unsigned cause,short a,short b){struct orbit_runtime *s=orbit_runtime_state();if(!s){runtime_stock_hold(cause,a,b);return;}enqueue(2,cause,(uint16_t)a|((uint32_t)(uint16_t)b<<16));}
void qring_io_dispatch(uint32_t a,uint32_t b){
    struct orbit_runtime *s=orbit_runtime_state();(void)start_runtime(s);
    if((a&0xffff)!=IO_ORBIT){runtime_stock_io(a,b);return;}
    if(!s)return;
    unsigned kind=(a>>16)&255;
    if(!kind){uint32_t mask=irq_lock();s->queued_tick=0;irq_unlock(mask);}
    uint32_t now=now_ms(s);
    if(s->operational)tick(s,now);
    else sec_tick(&s->security,now);
    if(kind==1||kind==2)button(s,kind,a>>24,b,now);
}
void qring_disconnected(void){
    struct orbit_runtime *s=orbit_runtime_state();if(!s)return;
    int keep=s->expected_disconnect&&s->owner_departing&&s->target==2&&s->intent&&s->hid.mode;
    s->expected_disconnect=s->owner_departing=s->legacy_mode=s->cached=0;s->upload.active=0;s->blocked=0;
    orbit_hid_connected(&s->hid,0);orbit_keyboard_disconnected();sec_disconnect(&s->security);
    if(!keep){s->intent=0;exit_mode(s);}
}
void qring_gap_dispatch(const uint8_t msg[8]){
    struct orbit_runtime *s=orbit_runtime_state();
    (void)start_runtime(s);
    if(s){
        if(msg[2]==2&&!msg[3]&&!msg[5])s->expected_disconnect=s->owner_departing&&sec_role(&s->security,msg[4])==SEC_OWNER;
        if(sec_gap(&s->security,msg,now_ms(s)))return;
    }
    runtime_stock_gap(msg);
}
