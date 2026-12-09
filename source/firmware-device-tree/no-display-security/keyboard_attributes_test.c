#include "keyboard_attributes.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
#define keyboard_map legacy_keyboard_map
#define keyboard_schema legacy_keyboard_schema
#include "../../../firmware/mods/keyboard_assets.h"
#undef keyboard_map
#undef keyboard_schema
_Static_assert(GATT_PERM_WRITE_ENCRYPTED_REQ==0x80,"SDK write encryption bit");
_Static_assert(GATT_PERM_READ_ENCRYPTED_REQ==0x08,"SDK read encryption bit");
_Static_assert((GATT_PERM_READ_ENCRYPTED_REQ|GATT_PERM_WRITE_ENCRYPTED_REQ)==0x88,"SDK CCCD encryption bits");
int main(void){
    assert(sizeof(pwn_keyboard_map)==sizeof(legacy_keyboard_map)&&sizeof(pwn_keyboard_schema)==sizeof(legacy_keyboard_schema));
    assert(!memcmp(pwn_keyboard_map,legacy_keyboard_map,sizeof(pwn_keyboard_map)));
    for(unsigned i=0;i<11;i++){
        assert(!memcmp(pwn_keyboard_schema[i],legacy_keyboard_schema[i],6));
        unsigned permission=pwn_keyboard_schema[i][6];
        assert(GATT_PERM_READ_AUTHEN_GET(permission)!=GATT_PERM_AUTHEN_MITM_REQ);
        assert(GATT_PERM_WRITE_AUTHEN_GET(permission)!=GATT_PERM_AUTHEN_MITM_REQ);
        if(i!=6&&i!=9)assert((permission&0xf0)==0);
        if(i!=6&&i!=8&&i!=9)assert(permission==legacy_keyboard_schema[i][6]&&permission==GATT_PERM_READ);
    }
    assert(pwn_keyboard_schema[6][6]==GATT_PERM_WRITE_ENCRYPTED_REQ);
    assert(GATT_PERM_WRITE_ENCRYPT_GET(pwn_keyboard_schema[6][6])&&!(pwn_keyboard_schema[6][6]&0x0f));
    assert(pwn_keyboard_schema[8][6]==GATT_PERM_READ_ENCRYPTED_REQ);
    assert(GATT_PERM_READ_ENCRYPT_GET(pwn_keyboard_schema[8][6])&&!(pwn_keyboard_schema[8][6]&0xf0));
    assert(pwn_keyboard_schema[9][6]==(GATT_PERM_READ_ENCRYPTED_REQ|GATT_PERM_WRITE_ENCRYPTED_REQ));
    assert(GATT_PERM_READ_ENCRYPT_GET(pwn_keyboard_schema[9][6])&&GATT_PERM_WRITE_ENCRYPT_GET(pwn_keyboard_schema[9][6]));
    assert(pwn_keyboard_schema[5][3]==0x04&&pwn_keyboard_schema[7][3]==0x12);
    assert(pwn_keyboard_schema[8][5]==8&&pwn_keyboard_schema[9][5]==2);
    assert(pwn_keyboard_schema[10][1]==0x08&&pwn_keyboard_schema[10][2]==0x29&&pwn_keyboard_schema[10][3]==5&&pwn_keyboard_schema[10][4]==1);
    puts("No-display keyboard attributes PASS: SDK encryption-only0x80/8/0x88, zero MITM, unchanged map/descriptors/properties, no new read-only writes");
}
