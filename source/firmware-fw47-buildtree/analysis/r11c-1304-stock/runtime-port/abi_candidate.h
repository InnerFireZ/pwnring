#ifndef PWNRING_R11C_ABI_CANDIDATE_H
#define PWNRING_R11C_ABI_CANDIDATE_H
#include <stdint.h>
/* Review-only names: none implements an actual sec_hal/runtime hardware port. */
int pwn_candidate_stored_level(unsigned conn,uint8_t *out);
int pwn_candidate_raw_context(unsigned conn,uint8_t out[7]);
int pwn_candidate_resolve(const uint8_t rpa[6],uint8_t out[7]);
/* Status0 means WAIT for a fresh qualified completion, NOT accepted/authenticated. */
int pwn_candidate_auth_wait(unsigned conn);
unsigned pwn_candidate_reject_pairing(unsigned conn,unsigned event);
/* Native B0 r1 points to ONE pointer word, whose target is an ephemeral8-byte msg.
 * Copy here, then synchronously invoke the unbound source publisher before return. */
int pwn_candidate_le_capture(uint8_t type,const void *callback_union);
/* Every symbol below is UNBOUND. Guard mocks are not thread/order evidence. */
int candidate_require_app_io(void);
int candidate_require_ordered_producer(const uint8_t message[8]);
int candidate_publish_gap_copy(const uint8_t message[8]);
int candidate_old_le_callback(uint8_t type,const void *data);
unsigned candidate_native_stored_level(unsigned conn,void *aligned_enum_output);
int candidate_native_raw_address(unsigned conn,uint8_t address[6],uint8_t *type);
int candidate_native_resolve(const uint8_t rpa[6],uint8_t address[6],void *aligned_enum_output);
unsigned candidate_native_authenticate(unsigned conn);
unsigned candidate_native_reject_display(unsigned conn,unsigned cause);
unsigned candidate_native_reject_input(unsigned conn,uint32_t passkey,unsigned cause);
unsigned candidate_native_reject_oob(unsigned conn,unsigned cause);
unsigned candidate_native_reject_numeric(unsigned conn,unsigned cause);
unsigned candidate_native_reject_just_works(unsigned conn,unsigned cause);
#endif
