#ifndef PWNRING_PLACEMENT_H
#define PWNRING_PLACEMENT_H
#include <stdint.h>
enum { PLACEMENT_SHOW=1, PLACEMENT_RESTORE=2, PLACEMENT_MAX_LEASE=5000 };
enum placement_phase { PLACEMENT_INACTIVE, PLACEMENT_SHOW_PENDING,
    PLACEMENT_SHOW_SUBMITTED, PLACEMENT_RESTORE_PENDING, PLACEMENT_RESTORE_SUBMITTED };
enum { PLACEMENT_BUSY=1, PLACEMENT_CANCEL=2, PLACEMENT_INVALIDATE_NORMAL=4 };
struct pwn_placement {
    uint32_t epoch,session,high_water,deadline;
    uint8_t normal[16],phase,normal_valid;
    uint16_t reserved;
};
struct pwn_placement_work { uint32_t epoch,session; uint8_t frame[16],action; };
/* Serialized APP caller validates authority, captured epoch, common request
 * header/token/checksum. Caller owns zero-initialized state; no port installed. */
unsigned pwn_placement_normal(struct pwn_placement *,uint32_t epoch,const uint8_t frame[16]);
/* Existing result codes:0 accepted only,2 malformed/stale,3 busy/unknown model. */
unsigned pwn_placement_command(struct pwn_placement *,uint32_t epoch,uint32_t now,
                             const uint8_t request[16],unsigned flags);
/* APP ticks/priority transitions must call prepare even without a command.
 * BUSY ends SHOW permanently; normal restoration waits until not busy.
 * NULL normal invalidates/cancels before stock fallback, preventing stale redraw. */
unsigned pwn_placement_prepare(struct pwn_placement *,uint32_t epoch,uint32_t now,
                             unsigned flags,struct pwn_placement_work *);
/* prepare -> synchronous submit -> submitted is one serialized APP operation.
 * Never queue work or retain it across normal updates. Result0 records submitted
 * only;5 failure remains pending;2 stale work ignored. No physical APPLIED API. */
unsigned pwn_placement_submitted(struct pwn_placement *,const struct pwn_placement_work *,int did_submit);
#endif
