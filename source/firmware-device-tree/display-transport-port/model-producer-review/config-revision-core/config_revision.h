#ifndef PWNRING_CONFIG_REVISION_H
#define PWNRING_CONFIG_REVISION_H
#include <stdbool.h>
#include <stdint.h>

/* Caller-owned, aligned state. Zero it only at genuine cold boot.
 * At most16 tickets per overlapping group; released tickets are not reused.
 * This prevents a delayed duplicate commit from finishing a newer writer. */
struct pwn_cfg_revision {
    uint32_t generation;
    uint16_t active;
    uint16_t issued;
};
struct pwn_cfg_writer {
    uint32_t future;
    uint16_t ticket;
    uint16_t reserved;
};
struct pwn_cfg_read {
    uint32_t committed;
};
_Static_assert(sizeof(struct pwn_cfg_revision) == 8, "revision state ABI");
_Static_assert(sizeof(struct pwn_cfg_writer) == 8, "private writer token ABI");

/* Initializes only a fresh all-zero state; never resets busy/failed/live state. */
bool pwn_cfg_boot_init(struct pwn_cfg_revision *state);
bool pwn_cfg_write_begin(struct pwn_cfg_revision *state, struct pwn_cfg_writer *writer);
/* Original writes/calls happen outside this core, between begin and commit. */
bool pwn_cfg_write_commit(struct pwn_cfg_revision *state, struct pwn_cfg_writer writer);
/* A future token identifies an intent only; start a fresh read after commit. */
struct pwn_cfg_read pwn_cfg_read_begin(const struct pwn_cfg_revision *state);
bool pwn_cfg_read_valid(const struct pwn_cfg_revision *state, struct pwn_cfg_read read_token);
#endif
