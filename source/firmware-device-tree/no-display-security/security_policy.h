#ifndef PWNRING_NO_DISPLAY_SECURITY_POLICY_H
#define PWNRING_NO_DISPLAY_SECURITY_POLICY_H
#include <stdint.h>
#include "pairing_activation.h"
enum { SEC_NONE, SEC_OWNER, SEC_HOST };
struct sec_state {
    uint32_t generation, claim_generation, enroll_generation, until, claim_until;
    uint8_t owner[7], host[7], claim_identity[7], link_context[7];
    uint8_t owner_valid, host_valid, conn, claim, window, enrolling, auth_complete, link_valid;
    struct pair_activation pairing;
    uint32_t last_now;
    uint8_t boot_ok, stack_ready, auth_requested; /* Locally requested or approved remote pairing pending. */
};
unsigned sec_port_level(unsigned conn);
int sec_port_identity(unsigned conn,uint8_t out[7]);
/* Current connection endpoint, including unresolved RPA; not an owner identity. */
int sec_port_link_context(unsigned conn,uint8_t out[7]);
int sec_port_boot_config(void);
int sec_port_authenticate(unsigned conn); /* Actual R11C binding remains unbound. */
const struct pair_ports *sec_pairing_ports(void);
void sec_port_pair_reply(unsigned conn,unsigned event,int accept);
void sec_init(struct sec_state *);
/* Call connect/disconnect from a verified current controller connection event. */
void sec_connect(struct sec_state *,unsigned conn);
void sec_disconnect(struct sec_state *);
void sec_stack_ready(struct sec_state *);
void sec_pairing_applied(struct sec_state *,uint32_t token,int success,uint32_t now);
unsigned sec_level(const struct sec_state *,unsigned conn);
unsigned sec_role(const struct sec_state *,unsigned conn);
int sec_open_physical_window(struct sec_state *,uint32_t now);
void sec_tick(struct sec_state *,uint32_t now);
int sec_request_owner_claim(struct sec_state *,unsigned conn,uint32_t now);
/* Caller must provide a fresh physical action initiated after this claim. */
int sec_confirm_owner_physical(struct sec_state *,uint32_t now);
/* Tag events at production using their verified connection generation, not at consumption. */
int sec_gap(struct sec_state *,const uint8_t msg[8],uint32_t event_generation,uint32_t now);
#endif
