/* Compile only: real supplied SDK declarations, no firmware or device calls. */
#include <stddef.h>
#include "patch_header_check.h"
#include "version.h"

_Static_assert(DEFINED_IC_TYPE == 12, "current SoC family");
_Static_assert(IMG_HEADER_SIZE == 1024, "vendor image envelope");
_Static_assert(DFU_HEADER_SIZE == 12, "control prefix");
_Static_assert(AppPatch == 0x2793, "application image identity");
_Static_assert(sizeof(T_IMG_CTRL_HEADER_FORMAT) == 12, "control layout");
_Static_assert(offsetof(T_IMG_HEADER_FORMAT, exe_base) == 0x1c, "execution base");
_Static_assert(offsetof(T_IMG_HEADER_FORMAT, load_base) == 0x20, "load base");
_Static_assert(offsetof(T_IMG_HEADER_FORMAT, load_len) == 0x24, "load length");
_Static_assert(offsetof(T_IMG_HEADER_FORMAT, image_base) == 0x28, "image base");
_Static_assert(offsetof(T_IMG_HEADER_FORMAT, git_ver) == 0x60, "SDK build metadata");
_Static_assert(sizeof(T_VERSION_FORMAT) == 16, "SDK version record");
_Static_assert(VERSION_MAJOR == 1 && VERSION_MINOR == 4 && VERSION_REVISION == 1 &&
               VERSION_BUILDNUM == 0, "supplied SDK version");
_Static_assert(VERSION_GCID == 0x1201a39e, "supplied SDK commit");
_Static_assert(CN_1 == 's' && CN_2 == 'd' && CN_3 == 'k' && CN_4 == '#' &&
               CN_5 == '#' && CN_6 == '#' && CN_7 == '#' && CN_8 == '#', "customer record");
