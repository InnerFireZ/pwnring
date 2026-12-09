#ifndef PWNRING_STAGED_PLACEMENT_BRIDGE_H
#define PWNRING_STAGED_PLACEMENT_BRIDGE_H
#include "hid_runtime.h"
#include "../placement.h"
struct pwn_placement_bridge {
    struct pwn_placement lease;
    uint32_t generation,restore_attempted_session;
};
/* UNBOUND: model returns1 only for an authoritative current normal frame and
 * nonzero display-owner generation in this epoch. A generation change cancels
 * placement. submit returns exactly1 only for bounded whole-packet submission
 * while epoch/generation still match. Partial failure quarantines TX at backend.
 * No cached blank, native alias, success stub or physical-completion contract. */
int runtime_placement_model(uint32_t epoch,uint8_t frame[16],uint32_t *generation);
int runtime_placement_submit(uint32_t epoch,uint32_t generation,const uint8_t frame[16]);
unsigned pwn_placement_request(struct orbit_runtime *,const uint8_t request[16],uint32_t now);
void pwn_placement_poll(struct orbit_runtime *,uint32_t now,unsigned flags);
void pwn_placement_preempt(struct orbit_runtime *);
void pwn_placement_invalidate(struct orbit_runtime *);
#endif
