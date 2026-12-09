Root reviewed the80-byte variant and repeated all32 compiled cases in a separate
temporary output tree. Object hash matches; frozen reports/logs were unchanged.
R6 is untouched by the wrapper and saved/restored by the real core. Native
registers, flags, store, mask and SP0/4 behavior match; maximum stack is72B.

Accepted for isolated integration as the standalone scalar12 owner. This choice
requires the independently checked bulk/default outer coverage; scalar0 must
retain its original body. State, native routing and actual caller context remain
unbound/unqualified. `flash_ready=false`.
