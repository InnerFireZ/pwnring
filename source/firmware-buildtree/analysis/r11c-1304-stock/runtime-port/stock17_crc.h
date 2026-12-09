#ifndef PWNRING_STOCK17_PROFILE_CRC_H
#define PWNRING_STOCK17_PROFILE_CRC_H
#include <stdint.h>
#include <stddef.h>
#ifndef PWNRING_SELECT_STOCK17_CRC_ABI
#error Select only after the exact stock17 CRC body/table/profile checks
#endif
/* hid_core validates length>=40 first; exclude the stored CRC bytes38/39. */
static inline uint16_t stock17_profile_crc(const uint8_t *p,size_t size){
    uint16_t (*crc)(uint16_t,const uint8_t *,unsigned)=(void *)(uintptr_t)0x82e4d3;
    return crc(crc(0xffff,p,38),p+40,(unsigned)size-40);
}
#define ORBIT_HID_PROFILE_CRC(p,size) stock17_profile_crc((p),(size))
#endif
