/* Real target-owned cold-zeroed state; no function substitute. */
#include "config_revision.h"
#if !defined(PWNRING_SELECT_CFG_COLD_REVISION)
#error Select only with reviewed expanded cold initialization
#endif
_Static_assert(sizeof(struct pwn_cfg_revision)==8,"Pinned revision storage");
struct pwn_cfg_revision UNBOUND_pwn_cfg_revision_state;
