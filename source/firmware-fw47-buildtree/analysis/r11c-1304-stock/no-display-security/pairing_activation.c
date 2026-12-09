#include "pairing_activation.h"
#include <stddef.h>
#define APPLY_TIMEOUT 5000u
#define PAIR_WINDOW 60000u
static int submit(struct pair_activation *s, const struct pair_ports *api, int open, uint32_t now) {
    if (s->token==UINT32_MAX || !api || !api->configure || !api->apply) goto failure;
    ++s->token;
    s->pending_open=(uint8_t)open;
    s->phase=open?PAIR_OPENING:PAIR_CLOSING;
    if (!api->configure(open,s->held)) goto failure;
    s->pending=1; s->deadline=now+APPLY_TIMEOUT;
    uint32_t token=s->token;
    enum pair_result result=api->apply(token);
    /* A synchronous callback may already have advanced to another operation. */
    if (s->pending && s->token==token && result!=PAIR_PENDING)
        pair_complete(s,api,token,result==PAIR_APPLIED,now);
    return !s->fault;
failure:
    s->pending=s->desired=s->held=0; s->fault=1; s->phase=PAIR_FAULT; return 0;
}
void pair_init(struct pair_activation *s) {
    uint8_t *p=(uint8_t *)s;
    for (unsigned i=0;i<sizeof(*s);++i) p[i]=0;
}
int pair_is_open(const struct pair_activation *s) {
    return s->phase==PAIR_OPEN && !s->pending && !s->fault && s->desired;
}
static int request(struct pair_activation *s, const struct pair_ports *api, int open, int held, uint32_t now) {
    if (open!=0 && open!=1) return 0;
    if (s->pending) {
        if (open) return 0;
        s->desired=s->held=0; return 1;
    }
    s->desired=(uint8_t)open; s->held=(uint8_t)(open&&held); s->fault=0;
    /* Confirm close before submitting open. Never overlap apply operations. */
    return submit(s,api,0,now);
}
int pair_request(struct pair_activation *s, const struct pair_ports *api, int open, uint32_t now) {return request(s,api,open,0,now);}
int pair_request_hid(struct pair_activation *s, const struct pair_ports *api, int open, uint32_t now) {return request(s,api,open,1,now);}
void pair_complete(struct pair_activation *s, const struct pair_ports *api, uint32_t token, int success, uint32_t now) {
    if (!s->pending || token!=s->token) return;
    int opened=s->pending_open;
    if ((int32_t)(now-s->deadline)>=0) { s->fault=1; s->desired=s->held=0; }
    s->pending=0;
    if (!success) { s->fault=1; s->desired=s->held=0; }
    if (opened) {
        if (success && s->desired && !s->fault) {
            s->phase=PAIR_OPEN; s->expires=now+PAIR_WINDOW;
        } else {
            /* The completed open may have activated after cancellation/timeout. */
            (void)submit(s,api,0,now);
        }
    } else {
        s->phase=s->fault?PAIR_FAULT:PAIR_CLOSED;
        if (success && s->desired && !s->fault) (void)submit(s,api,1,now);
    }
}
void pair_tick(struct pair_activation *s, const struct pair_ports *api, uint32_t now) {
    if (s->pending && (int32_t)(now-s->deadline)>=0) {
        s->fault=1; s->desired=s->held=0;
        /* Wait for this completion before submitting cleanup; policy stays closed. */
    } else if (pair_is_open(s) && !s->held && (int32_t)(now-s->expires)>=0) {
        s->desired=0; (void)submit(s,api,0,now);
    }
}
