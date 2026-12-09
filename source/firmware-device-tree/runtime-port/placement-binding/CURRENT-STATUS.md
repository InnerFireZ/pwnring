# Current placement implementation status

The parent PLACEMENT.md is a hash-pinned historical requirement snapshot.
Its implementation status is superseded by this notice and the integration README.

Current status, 2026-11-26: the existing `runtime_display` is bound to the native
sender. Its void, potentially unbounded FIFO call supplies no physical display
confirmation or display lease. The older "unbound" description below is
superseded. Operation9 is now implemented in the isolated staged core/bridge;
see `placement-binding/integration/README.md` and
`../placement-integration/PROTOCOL.md`. Its ACK means accepted, not physically
confirmed. The two genuine missing backend ports are `runtime_placement_model`
and `runtime_placement_submit`; neither has a production body or installed
native observers/arbiter. No whole-image fit or flash approval follows from the
staged source. The requirement and original design notes below remain separate
from implementation evidence.

