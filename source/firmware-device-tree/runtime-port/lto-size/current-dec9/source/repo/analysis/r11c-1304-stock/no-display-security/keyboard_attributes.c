#include "keyboard_attributes.h"
#include <stddef.h>
_Static_assert(sizeof(void*)!=4||sizeof(T_ATTRIB_APPL)==28,"SDK ARM record stride");
_Static_assert(sizeof(void*)!=4||offsetof(T_ATTRIB_APPL,permissions)==24,"SDK ARM permission offset");
/* Keyboard-only Report Protocol: ID5, modifier/reserved/six key slots (8 bytes). */
const uint8_t pwn_keyboard_map[45]={
  0x05,0x01,0x09,0x06,0xa1,0x01,0x85,0x05,0x05,0x07,0x19,0xe0,0x29,0xe7,
  0x15,0x00,0x25,0x01,0x75,0x01,0x95,0x08,0x81,0x02,0x75,0x08,0x95,0x01,
  0x81,0x01,0x15,0x00,0x25,0x65,0x19,0x00,0x29,0x65,0x75,0x08,0x95,0x06,
  0x81,0x00,0xc0
};
/* flags, UUID LE, first two inline value bytes, length, permissions.
 * The verified Realtek attribute record has stride28; other bytes stay zero. */
const uint8_t pwn_keyboard_schema[11][7]={
  {2,0x00,0x28,0x12,0x18,2,1}, /* 0 HID service */
  {2,0x03,0x28,0x02,0,1,1},    /* 1 info declaration */
  {2,0x4a,0x2a,0x11,0x01,4,1},/* 2 info: HID1.11, country0, connectable flag2 */
  {2,0x03,0x28,0x02,0,1,1},    /* 3 map declaration */
  {4,0x4b,0x2a,0,0,sizeof(pwn_keyboard_map),1}, /* 4 map */
  {2,0x03,0x28,0x04,0,1,1},    /* 5 control point declaration */
  {4,0x4c,0x2a,0,0,1,GATT_PERM_WRITE_ENCRYPTED_REQ}, /* 6 encrypted write */
  {2,0x03,0x28,0x12,0,1,1},    /* 7 input declaration */
  {4,0x4d,0x2a,0,0,8,GATT_PERM_READ_ENCRYPTED_REQ}, /* 8 encrypted input read */
  {0x12,0x02,0x29,0,0,2,GATT_PERM_READ_ENCRYPTED_REQ|GATT_PERM_WRITE_ENCRYPTED_REQ}, /* 9 encrypted CCCD */
  {0x12,0x08,0x29,5,1,2,1}   /* 10 report reference ID5/input */
};
