#ifndef PWNRING_HAL_BUFFER_STAGE_H
#define PWNRING_HAL_BUFFER_STAGE_H
#include <stdint.h>
typedef unsigned (*pwnring_level_query)(unsigned connection,void *enum_output);
typedef int (*pwnring_rpa_query)(const uint8_t rpa[6],uint8_t address[6],void *enum_output);
/* No ROM addresses: pass a separately verified API. Outputs change only on success. */
int pwnring_stage_level(pwnring_level_query query,unsigned connection,uint8_t *output);
int pwnring_stage_resolve(pwnring_rpa_query query,const uint8_t rpa[6],uint8_t output[7]);
#endif
