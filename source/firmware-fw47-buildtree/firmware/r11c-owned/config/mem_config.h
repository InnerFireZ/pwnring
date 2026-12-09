#ifndef MEM_CONFIG_H
#define MEM_CONFIG_H
#include "flash_map.h"
/* APP_BANK selects the source header's image-base expression, not a device
 * bank change. SDK get_active_ota_bank_addr/flash_get_bank_* retain their own
 * vendor configuration; this project supplies no replacement bank table. */
#define APP_BANK 0
#define FEATURE_RAM_CODE 0
#define FEATURE_ENCRYPTION 0
/* Root's pinned current-stock17 APP SystemInit call at82669e:
 * update_ram_layout(0x7000,0x7400,0). No ROM body was inspected. */
/* Isolated candidate: move20KiB from reserved globals to shared heap. */
#define APP_GLOBAL_ADDR 0x00207c00u
#define APP_GLOBAL_SIZE 0x00002000u
#define HEAP_DATA_ON_SIZE 0x0000c400u
#define SHARE_CACHE_RAM_SIZE 0u
/* Zero cache owns no bytes. No unqualified upperstack/reserved-RAM sizes. */
#define SHARE_CACHE_RAM_ADDR 0x00216000u
#endif
