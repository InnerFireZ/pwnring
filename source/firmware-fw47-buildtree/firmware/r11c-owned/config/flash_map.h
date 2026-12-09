#ifndef PWNRING_OWNED_FLASH_MAP_H
#define PWNRING_OWNED_FLASH_MAP_H
/* Selected output-image geometry ONLY. This does not describe/switch the
 * active physical bank or replace ROM/upperstack/FTL/staging reservations.
 * Other bank/data/flash-capacity macros are intentionally not invented. */
#define BANK0_APP_ADDR 0x00826000u
#define BANK0_APP_SIZE 0x00024000u
#endif
