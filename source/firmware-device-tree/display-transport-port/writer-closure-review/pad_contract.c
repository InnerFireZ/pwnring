#include "rtl876x_pinmux.h"
_Static_assert(UART0_TX==35 && UART0_RX==36,"native pinmux function selectors");
_Static_assert(PAD_SW_MODE==0 && PAD_PINMUX_MODE==1,"native pad modes");
_Static_assert(PAD_IS_PWRON==1,"native pad power flag");
_Static_assert(PAD_PULL_UP==0 && PAD_PULL_NONE==2,"native pull selectors");
_Static_assert(PAD_OUT_DISABLE==0 && PAD_OUT_LOW==0,"native output arguments");
