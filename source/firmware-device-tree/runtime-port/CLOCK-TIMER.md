# Brightness, guarded timer, and selected public uptime

Native83aff8's literal83b1dc is20dbc0;83affc..83b004 copies bytes+3/+4 to frame8/9.
Selected brightness getters read only20dbc3/20dbc4. Four value-pair fixtures compare
compiled getters with the native constructor, preserve neighbors, and rerun on
the FINAL partial. Physical LED/brightness/charge behavior remains unverified.

Six native829c90 helper cases prove forwarding: R0=handle**, R1=callback,
R2=milliseconds, R3=periodic. Existing handles call13694 restart(handle**,ms).
New handles call13634 create(handle**,name,id1,ms,periodic,callback), then13670
start(handle**) EVEN AFTER create failure. Return is start/restart result, not
proof of a valid newly created handle or live callback. SDK os_timer.h167/226/288
corroborates six/one/two arguments. ROM calls are modeled. This unguarded helper is
not selected for the runtime timer port.

Selected stock17_timer.c instead uses those actual native create/start imports
with the documented boolean/handle contract. It refuses occupied/null handles,
null callbacks and any period except the core's20ms. It requires both creation
success and a nonnull output before starting a periodic timer. Rejected start
requests delete the owned handle through136e0, the same delete import used by
native829cbc; failed cleanup retains at most the one attempted timer because
start_runtime never retries. Eleven compiled cases cover all guards, inconsistent
create result/handle outputs, both cleanup outcomes and accepted periodic start.
API results/handle updates are modeled; actual callback liveness/context and real
APP wake delivery remain hardware/integration limits, not claims of these fixtures.

Native8279f2 reads40000130 and selects32000/32768 from2001ec, then converts/rebases
into seconds: it is not runtime_ticks. Literals827a8c/90/94/98 resolve to40000100/
2089a4/2001e0/209a68. Counter reset/wrap/monotonic lifetime and source stability or
rebasing remain unproved for this rejected raw domain. An earlier frequency
primitive read2001ec with all256 values compared against native rate selection;
that primitive is superseded in production by UPTIME-BINDINGS.md. The selected
public os_sys_time_get uses true1000Hz units, actual100Hz kernel/10ms resolution
and modulo32 milliseconds. Registration makes no pre-scheduler uptime call.

Physical hold BL83b4dc fires at count7. Capture genuine press-start time in the
qualified OS-ms domain; callback-time now would relabel an earlier held button as
fresh owner confirmation. Core freshness tests pass; hardware timestamp origin
is still a dependency. No RTC tick address is guessed or bound. Timer imports are
the exact existing native call edges; no new live capture was used.
