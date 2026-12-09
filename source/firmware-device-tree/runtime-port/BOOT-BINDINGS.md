# Selected stock17 cold boot and private provider

The exact stock17 RAM-init call is BL826708->826450. The selected replacement
`pwn_stock17_ram_initialize` calls that original entry first, then invokes the
existing cold-zero-only allocator initialization at20e030. It does not replace a
shared ROM copy/zero function. The call's native continuation overwritesR0, so no
original return value is required. SP/callee ownership and the original initialization
path remain intact.

Required candidate layout and dataword:

| Item | Required value |
| --- | --- |
| Original BSS length word826730 |5814->64ac |
| Original BSS start |208754 |
| Reserved APP globals exclusive end |20ec00 |
| Private prefix/state |20e030..20e87c,2124 bytes |
| Copied event queue |20e87c..20ead4,600 bytes |
| Remaining private span |20ead4..20ec00,300 bytes |

`runtime_private_store_port` returns NULL unless the compiled queue is at20e87c,
the BSS-length word equals64ac, and cold initialization set the private ready token.
The generic allocator still refuses dirty/live state and occupied anchors, and
never resets an exhausted queue epoch. Provider and private-storage code do not
borrow stock callback words or heap storage.

`integrated_boot_check.py` links the final preferred object, executes the actual
compiled wrapper/provider and original native copy/zero/overlay/UART paths, then
checks real anchor/state/metadata after HID registration and repeated stock
overlays. Two dirty fill patterns and heap/prefix redzones are retained. New
negative controls require disabled registration when the BSS expansion is missing
or the final queue address is wrong. ROM copies/clear/log, cached security setter
status, clock and GATT registration/resource acceptance remain explicit substitutes.
Generic plumbing fixtures continue to substitute a provider solely to exercise
their address-independent allocator cases; this integrated check uses the actual
selected provider and no synthetic qualification flag.

This defines an offline candidate's exact boot/provider installation contract.
It does not prove every indirect stock write, actual IRQ delivery, stack high-water
or physical behavior. Hardware debug/recovery tools are unavailable and are not a
prerequisite for authorized offline linking/packaging. A package builder must verify
all three hook/BSS/queue conditions against its final image; stock originals remain
unchanged. No image, live activation or flash is produced here.
