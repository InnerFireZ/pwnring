#include "hid_runtime.h"
#if UINTPTR_MAX==UINT32_MAX
_Static_assert(sizeof(struct orbit_hid)==1600,"Executor RAM capacity unchanged");
#endif
#ifdef PWNRING_R11C_HOT_LAYOUT
_Static_assert(offsetof(struct orbit_hid,length)==0,"Target hot fields first");
_Static_assert(offsetof(struct orbit_hid,profile)==24,"Target profile remains1576 bytes");
#else
_Static_assert(offsetof(struct orbit_hid,profile)==0,"Portable default layout unchanged");
#endif
const unsigned runtime_state_bytes=sizeof(struct orbit_runtime);
const unsigned runtime_anchor_bytes=sizeof(struct runtime_anchor);
const unsigned runtime_event_bytes=sizeof(struct runtime_event);
const unsigned runtime_state_alignment=_Alignof(struct orbit_runtime);
