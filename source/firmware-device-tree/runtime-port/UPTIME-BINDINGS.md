# Current-unit public millisecond uptime

The selected clock uses documented os_sys_time_get at Thumb13163, returning
uint64_t milliseconds since scheduler start; runtime_ticks retains its low32
bits. runtime_frequency returns1000 units/second. Current native resolution is
10milliseconds, not one callback per millisecond. No nominal timer counting,
rawRTC width assumption, wall-clock base, crystal-rate scaling or fabricated
time value is used.

Root's separate authorized CLOCK-only read captures establish current-unit ROM
wrappers13162/13180, pointer literals, fallback13850/13876, kernel getterfcf6,
division3f97a and the directly reached arithmetic tail. Exact unit/HW/stock12,
repeated source guards, per-sample hashes, trace hashes and UART restoration are
checked. No new live operation is performed by these offline tests.

SDK symbol exports identify13163/13181 as public time/tick APIs and scheduler
131c3; actual wrapper ABI returns R0/R1 and supports bool(uint64_t*) patch hooks.
Current patch slots201580/201584 arezero. Literal13c10→200364 and13c14→200464
address public OTP shadow fields:20037d bit0=UseAliOS (captured0), and200484=
os_tick_rate_HZ (captured100). ARM compiler assertions pin these packed-struct
offsets against SDKotp.h; this is a fixed OS configuration, not a wall-time reset.
Kernel getter's literal10014→201340 and aligned load+0xc reads tick word20134c.
Actual native fallback computes low32(ticks*(1000/100)), then R1zero. Its output
has the documented32-bit overflow and preserves elapsed modulo32 through raw
kernel tick wrap. Public API and normal scheduler lifetime provide the source
contract; hardware timing, low-power accuracy/reset behavior are not measured.

Registration does not need time and now makes NO pre-scheduler uptime call.
The first normal APP dispatch seeds ticks and millis from the same real uptime
sample when units are1000. PWNRING_R11C_OS_MILLISECONDS requires exactly1000Hz
and directly mirrors each later uptime value to ticks/millis, fraction0. This
matches generic conversion for every modulo32 sample with an initial identical
timestamp and zero fraction. Generic1000/32000/32768 conversion/default layouts
remain available when the target flag is absent; no protocol or profile changes.
The common absolute-ms domain can be used by a separately qualified genuine
press-start producer; GPIO/context/producer installation is not inferred here.

The direct-ms target saves74bytes versus the same native API with generic1000Hz
conversion:12193→12119 raw flash, net60bytes below previous1ee39f55/12179 while
closing runtime_ticks. Experimental/selected hash isdec9b89ba59d6283541c2167377a7af7b9de93c33d7cd76a40f22185672435a2.
All17 roots, both staging exports, state2108/prefix2124/queue600 at20e87c and
total private reservation2806/3024 remain. No LTO or safety check removal occurs.

Tests include the reproduced before-fix pre-scheduler-read failure; supported/
rejected clock-unit and first-APP timestamp checks in sanitized full runtime
variants;70000 generic-unit/wrap/identity cases; actual compiled provider and
FINAL now_ms through captured API/getter/division instructions; and all existing
FINAL ABI/name/service/boot/security/queue suites. Only the kernel tick input is
synthetic in native CLOCK cases. Synthetic patch callback cases are separate
ABI checks and are never installed on hardware. See release-status.json for
completed qualification; no isolated measurement alone claims readiness.

CLOCK-CONTRACT-GAP.md remains the historical pre-capture rejection receipt; its
missing public API facts are superseded by these specific new CLOCK captures.
runtime_notify and sec_port_apply_pairable remain unresolved. No image or flash;
hardware_activated=false, flash_ready=false.
