#include "config_revision.h"
#include <assert.h>
#include <limits.h>
#include <stdio.h>

static uint32_t mask;
static unsigned checks, action;
static struct pwn_cfg_revision *interrupt_state;
static struct pwn_cfg_writer interrupt_writer;
#define CHECK(x) do { ++checks; assert(x); } while (0)

uint32_t pwn_cfg_test_irq_save(void)
{
    uint32_t prior = mask;
    mask = 1;
    return prior;
}
void pwn_cfg_test_irq_restore(uint32_t prior)
{
    assert(mask == 1);
    mask = prior;
    if (action && !mask) {
        unsigned selected = action;
        action = 0;
        assert(pwn_cfg_write_begin(interrupt_state, &interrupt_writer));
        if (selected == 1) assert(pwn_cfg_write_commit(interrupt_state, interrupt_writer));
    }
}

static void protocol(uint32_t prior)
{
    struct pwn_cfg_revision s = {0};
    struct pwn_cfg_writer a, b, c, bad;
    mask = prior;
    CHECK(!pwn_cfg_read_begin(&s).committed);
    CHECK(!pwn_cfg_write_begin(&s, &a) && !a.future && !a.ticket);
    CHECK(!s.generation && mask == prior);
    CHECK(pwn_cfg_boot_init(&s));
    CHECK(!pwn_cfg_boot_init(&s) && s.generation == 1);
    struct pwn_cfg_read old = pwn_cfg_read_begin(&s);
    CHECK(old.committed == 1);
    CHECK(pwn_cfg_write_begin(&s, &a));
    CHECK(a.future == 2 && a.ticket == 1 && !pwn_cfg_read_begin(&s).committed);
    CHECK(pwn_cfg_write_begin(&s, &b) && b.future == a.future && b.ticket != a.ticket);
    CHECK(pwn_cfg_write_commit(&s, a));
    CHECK(!pwn_cfg_write_commit(&s, a) && !pwn_cfg_read_begin(&s).committed);
    CHECK(pwn_cfg_write_begin(&s, &c) && c.ticket != a.ticket && c.ticket != b.ticket);
    CHECK(!pwn_cfg_write_commit(&s, a));
    bad = c; bad.ticket = 3;
    CHECK(!pwn_cfg_write_commit(&s, bad));
    bad = c; bad.reserved = 1;
    CHECK(!pwn_cfg_write_commit(&s, bad));
    CHECK(pwn_cfg_write_commit(&s, c) && !pwn_cfg_read_begin(&s).committed);
    CHECK(pwn_cfg_write_commit(&s, b));
    struct pwn_cfg_read stable = pwn_cfg_read_begin(&s);
    CHECK(stable.committed == a.future && pwn_cfg_read_valid(&s, stable));
    CHECK(!pwn_cfg_read_valid(&s, old));
    /* Same final field values do not reuse the previous owner/revision. */
    CHECK(pwn_cfg_write_begin(&s, &a) && pwn_cfg_write_commit(&s, a));
    CHECK(pwn_cfg_write_begin(&s, &b));
    CHECK(!pwn_cfg_write_commit(&s, a));
    CHECK(pwn_cfg_write_commit(&s, b));
    CHECK(!pwn_cfg_read_valid(&s, stable) && mask == prior);

    /* Early publication names a future configuration, never a coherent frame. */
    int fields[2] = {1, 1};
    CHECK(pwn_cfg_write_begin(&s, &a));
    uint32_t intent = a.future;
    fields[0] = 2;
    int early[2] = {fields[0], fields[1]};
    CHECK(!pwn_cfg_read_begin(&s).committed && mask == prior);
    fields[1] = 2;
    CHECK(pwn_cfg_write_commit(&s, a));
    stable = pwn_cfg_read_begin(&s);
    CHECK(stable.committed == intent && early[1] != fields[1]);
    int fresh[2] = {fields[0], fields[1]};
    CHECK(pwn_cfg_read_valid(&s, stable) && fresh[0] == 2 && fresh[1] == 2);

    /* Initial generation is not recreated by read, failed begin, or re-init. */
    struct pwn_cfg_revision overflow = {UINT32_MAX - 1, 0, 0};
    CHECK(!pwn_cfg_write_begin(&overflow, &a));
    CHECK(overflow.generation == UINT32_MAX && !pwn_cfg_read_begin(&overflow).committed);
    CHECK(!pwn_cfg_boot_init(&overflow) && !pwn_cfg_write_begin(&overflow, &a));
    CHECK(overflow.generation == UINT32_MAX && mask == prior);
    struct pwn_cfg_revision not_fresh = {0, 1, 0};
    CHECK(!pwn_cfg_boot_init(&not_fresh) && !pwn_cfg_read_begin(&not_fresh).committed);
    CHECK(not_fresh.generation == 0 && mask == prior);
}

static void ticket_overflow(uint32_t prior, int reuse_attempt)
{
    struct pwn_cfg_revision s = {0};
    struct pwn_cfg_writer writers[17];
    mask = prior;
    CHECK(pwn_cfg_boot_init(&s));
    for (unsigned i = 0; i < 16; ++i) {
        CHECK(pwn_cfg_write_begin(&s, &writers[i]));
        if (reuse_attempt && i) CHECK(pwn_cfg_write_commit(&s, writers[i]));
    }
    CHECK(!pwn_cfg_write_begin(&s, &writers[16]));
    CHECK(s.generation == UINT32_MAX && !pwn_cfg_read_begin(&s).committed);
    CHECK(!pwn_cfg_write_commit(&s, writers[0]));
    CHECK(!pwn_cfg_boot_init(&s) && mask == prior);
}

static void preemption(void)
{
    struct pwn_cfg_revision s = {0};
    struct pwn_cfg_writer a;
    mask = 0; CHECK(pwn_cfg_boot_init(&s));
    interrupt_state = &s;
    action = 1;
    struct pwn_cfg_read raced = pwn_cfg_read_begin(&s);
    CHECK(!pwn_cfg_read_valid(&s, raced));
    action = 2;
    CHECK(pwn_cfg_write_begin(&s, &a));
    CHECK(a.future == interrupt_writer.future && a.ticket != interrupt_writer.ticket);
    CHECK(pwn_cfg_write_commit(&s, a) && !pwn_cfg_read_begin(&s).committed);
    CHECK(pwn_cfg_write_commit(&s, interrupt_writer));
    CHECK(pwn_cfg_read_begin(&s).committed == a.future && mask == 0);
}

int main(void)
{
    for (uint32_t prior = 0; prior < 2; ++prior) {
        protocol(prior);
        ticket_overflow(prior, 0);
        ticket_overflow(prior, 1);
    }
    preemption();
    printf("PASS %u host assertions, prior PRIMASK0/1, early intent and preemptions\n", checks);
}
