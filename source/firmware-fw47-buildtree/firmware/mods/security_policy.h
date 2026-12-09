#ifndef ORBIT_SECURITY_POLICY_H
#define ORBIT_SECURITY_POLICY_H
#include <stdint.h>
enum { SEC_NONE, SEC_OWNER, SEC_HOST };
struct sec_state {
    uint32_t generation, claim_generation, until, claim_until;
    uint8_t owner[7], host[7]; /* resolved six-byte identity and normalized type */
    uint8_t owner_valid, host_valid, conn, claim, window, enrolling, auth_valid;
};
/* Implement only with verified stack APIs. Never return a synthetic success. */
unsigned sec_port_level(unsigned conn);
int sec_port_identity(unsigned conn, uint8_t out[7]);
/* Enable must configure DisplayOnly, fresh passkeys and MITM before pairable. */
int sec_port_pairable(int enabled);
int sec_port_display_passkey(unsigned conn);
void sec_port_pair_reply(unsigned conn, unsigned event, int accept);
void sec_port_disconnect(unsigned conn);
void sec_init(struct sec_state *s);
void sec_connect(struct sec_state *s, unsigned conn);
void sec_disconnect(struct sec_state *s);
unsigned sec_level(const struct sec_state *s, unsigned conn);
unsigned sec_role(const struct sec_state *s, unsigned conn);
int sec_open_physical_window(struct sec_state *s, uint32_t now);
void sec_tick(struct sec_state *s, uint32_t now);
/* Claim operation8 only prepares a claim; a later physical hold confirms it. */
int sec_request_owner_claim(struct sec_state *s, unsigned conn, uint32_t now);
int sec_confirm_owner_physical(struct sec_state *s, uint32_t now);
/* Return1 for pairing events consumed; root forwards all other stock events. */
int sec_gap(struct sec_state *s, const uint8_t msg[8], uint32_t now);
#endif
