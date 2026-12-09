/* Compile only: image-header space accounting; no image/key/device data read. */
#include "patch_header_check.h"
_Static_assert(sizeof(T_IMG_HEADER_FORMAT)==480,"Vendor application header layout");
_Static_assert(sizeof(T_AUTH_HEADER_FORMAT)==544,"Vendor remaining header layout");
_Static_assert(sizeof(T_IMG_HEADER_FORMAT)+sizeof(T_AUTH_HEADER_FORMAT)==IMG_HEADER_SIZE,
               "The complete 1KB image header is assigned vendor structure space");
