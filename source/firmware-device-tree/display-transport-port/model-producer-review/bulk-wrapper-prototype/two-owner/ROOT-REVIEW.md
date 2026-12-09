Root reviewed the fixed shared136-byte assembly and repeated40 paired native
cases plus the repeated-default checks in a temporary output tree. The wrapper
object matches exactly; author reports/logs stayed unchanged.

The code brackets the original bodies, preserving their post-body outputs and
architectural LR across commit. Busy/failed tracking, SP0/4 alignment and native
write/notification order are covered. Defaults execute on every invocation,
without a cold-only assumption. The new committed generation advances on repeat.

Accepted for isolated configuration-binding integration with the real scalar12
variant and reviewed cold-init extension. Keep the bulk veneer/proxy at their
qualified83a854/83a85c addresses. Defaults entry remains original; its sole observed
BL8272b0 needs an explicit guarded replacement. State may be allocated only in
the new isolated placement experiment, with the exact8-byte RAM/boot checks.

Actual caller privilege/stack margin, queue intent/defer/re-read integration,
all ownership/transport providers, final placement and boot remain unproved.
No production/flash approval follows. `flash_ready=false`.
