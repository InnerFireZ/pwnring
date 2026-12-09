#include "config_revision.h"
#include <limits.h>

#if defined(PWNRING_CONFIG_REV_HOST)
extern uint32_t pwn_cfg_test_irq_save(void);
extern void pwn_cfg_test_irq_restore(uint32_t prior);
#define irq_save pwn_cfg_test_irq_save
#define irq_restore pwn_cfg_test_irq_restore
#elif defined(__arm__) && defined(__thumb__)
static inline uint32_t irq_save(void)
{
    uint32_t prior;
    __asm__ volatile("mrs %0, primask\n\tcpsid i" : "=r"(prior) :: "memory");
    return prior;
}
static inline void irq_restore(uint32_t prior)
{
    __asm__ volatile("msr primask, %0" :: "r"(prior) : "memory");
}
#else
#error "Select the M0 target or explicit host test IRQ model"
#endif

bool pwn_cfg_boot_init(struct pwn_cfg_revision *state)
{
    uint32_t prior = irq_save();
    bool fresh = !(state->generation | state->active | state->issued);
    if (fresh) state->generation = 1;
    irq_restore(prior);
    return fresh;
}

bool pwn_cfg_write_begin(struct pwn_cfg_revision *state, struct pwn_cfg_writer *writer)
{
    uint32_t prior = irq_save(), future = 0;
    uint16_t ticket = 0;
    if (state->generation && state->generation != UINT32_MAX) {
        if (!state->active) {
            if (++state->generation != UINT32_MAX) state->issued = 0;
        }
        if (state->generation != UINT32_MAX) {
            uint32_t available = (uint16_t)~state->issued;
            ticket = (uint16_t)(available & (0u - available));
            if (ticket) {
                state->issued |= ticket;
                state->active |= ticket;
                future = state->generation;
            } else state->generation = UINT32_MAX;
        }
    }
    irq_restore(prior);
    writer->future = future;
    writer->ticket = ticket;
    writer->reserved = 0;
    return future != 0;
}

bool pwn_cfg_write_commit(struct pwn_cfg_revision *state, struct pwn_cfg_writer writer)
{
    uint32_t prior = irq_save();
    uint16_t bit = writer.ticket;
    bool valid = writer.future && writer.future != UINT32_MAX &&
        writer.future == state->generation && !writer.reserved &&
        bit && !(bit & (bit - 1u)) && (state->active & bit);
    if (valid) state->active &= (uint16_t)~bit;
    irq_restore(prior);
    return valid;
}

struct pwn_cfg_read pwn_cfg_read_begin(const struct pwn_cfg_revision *state)
{
    uint32_t prior = irq_save();
    struct pwn_cfg_read token = {
        !state->active && state->generation != UINT32_MAX ? state->generation : 0
    };
    irq_restore(prior);
    return token;
}

bool pwn_cfg_read_valid(const struct pwn_cfg_revision *state, struct pwn_cfg_read read_token)
{
    struct pwn_cfg_read current = pwn_cfg_read_begin(state);
    return current.committed && current.committed == read_token.committed;
}
