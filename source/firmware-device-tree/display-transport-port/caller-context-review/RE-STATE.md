# Five ordinary display caller sites: current checkpoint

Stock17 only, SHA256
`2d0f480efde36a17bdd1896020fff2a4f2b3105da72077b1d0b9664a29aaf1c2`.
VA=file offset+825fb0. Capstone and isolated Unicorn use the supplied original;
no decompiler database or original image was changed. No ROM implementation,
Bluetooth/authentication/lifecycle workflow or live peripheral was followed.

## Concrete context and data flow

| New site | Established behavior | Context limit |
|---|---|---|
|827382|Six-argument registration passes callback8272c3, name`qc_app`, stack3584, priority1, parameter0, handle208a48|Descriptor matches supplied task API; opaque OS implementation/IPSR not executed|
|827326|Registered callback's loop invokes queued-screen consumer838a58|Concrete foreground `qc_app` task-style path, not a direct IRQ send|
|838aaa|Queued cause0f calls formatter8387d8 with signed halfwords from record+2/+4|Copies and clears two6-byte records at20d82e; body requires application mode208a08=3|
|838a1e|Formatter submits a complete16-byte stack-owned frame to83af72|Exact pre-orientation/source-copy boundary; caller buffer expires on return|
|83b19c|Registers callback83afe7 with interval500/periodic1 if handle20dbbc is empty|Software-timer callback path; its actual task/IRQ context remains unqualified|

The registered callback begins at8272c2. Its display initialization chain is
8272c8→827276→8272b0→83b29e→83b2be→83b32a, before its wait/dispatch loop at
8272f2 onward. That is initialization inside the named task-style callback, not
evidence of a separate Reset/early-boot draw. Its opaque other subsystem calls
were not followed. Creation can precede the custom runtime's operational state;
this chunk does not establish OS-clock legality or readiness for every producer.

The formatter starts the separate refresh registration at83892a or838964. Its
callback83afe6 later uses the previously reviewed native frame call83b17e. A
caller being a software-timer callback does not make it the same serialized task
as`qc_app`. The supplied timer header promises callback invocation on expiry but
does not close the actual native dispatcher context here.

## New focused proof

Run:

```
/usr/bin/python3.13 analysis/r11c-1304-stock/display-transport-port/caller-context-review/check_callers.py
```

Three discriminating groups pass: actual task descriptor construction, three
queued-frame/readiness cases, and two timer-handle cases. All cases preserve
saved registers/SP and stack guards. The real existing inline switch helper
executes; public OS/copy/clear and timer-registration boundaries are explicitly
modeled. Capture returns before83af72's implementation, so UART is never touched.

The queued-frame fixture deliberately uses selector255 to exercise a contained
default formatting path without following sensor or other subsystem getters.
It proves owned16-byte buffer transfer and branch selection, **not valid normal
screen contents or a usable blank fallback**. The readiness-mode2 case emits no
frame; no-pending case leaves the records untouched.

The older statement that the consumer ignores cause0f is contradicted by actual
switch-helper execution: cause0f reaches838aaa and the formatter; cause0e is
ignored. The consumer itself is not the renderer;8387d8 constructs the frame.
Root independently corrected `pulse-removal-review/menu-map.md` and the menu
binding README. The frozen195-input fixture and old receipt remain unchanged;
their hard-coded metadata was outside the publisher-substituted test scope and
was not silently rehashed. This worker did not edit those two documents or rerun
unchanged fixtures for their correction.

## Backend ownership progress and remaining edges

There are now two concrete original-native frame observation sites: queued UI
838a1e and periodic refresh83b17e. Both provide16 bytes before the shared native
orientation/send path. A source observer would have to copy before return and
distinguish those native producers from custom placement/HID source output;
blindly caching the common sender would risk treating an overlay as normal.

This advances capture-point provenance, not installation of an authoritative
normal-model backend. Frame bytes alone do not identify an ownership transition.
Queued actions versus same-owner periodic updates still require a generation/
priority policy. No shared arbiter/quarantine or exclusive UART ownership is
established by these bodies. Inherited UART IRQ ownership, timer context and
controller submission/visible-completion contracts remain separate unknowns.

Precise incoming references left for a later bounded chunk:

- Task registrar827348 has observed caller82697e; that caller was not followed.
- Queued-screen producer838aca has observed callers83376a,8338a0,8338e8,83395a,
  83b218,83b4dc and83b506. Their producer/priority roles were not expanded here.
  Existing physical IRQ evidence separately establishes the button route; it
  was reused rather than rerun. A queued IRQ-origin action is not itself an IRQ
  UART write.
- Refresh registration's two formatter branches are known, but the opaque
  timer dispatcher that invokes83afe7 is outside this chunk.

The exact original direct-reference inventory is bounded evidence. Computed or
indirect calls and every possible external IRQ writer are not globally disproved.
No timeout, loop budget, driver, frame cache, canonical hook or release flag was
added. `flash_ready=false`.
