# Independent four-site audit: actual64e packed candidate

No must-fix finding in the four reviewed hooks. This reviews the actual new
23-record offline packing, not the old8d7c layout or merely retained roots.
Original stock17 SHA256 is
`2d0f480efde36a17bdd1896020fff2a4f2b3105da72077b1d0b9664a29aaf1c2`.

- Full component: `64e090b50153fba75b661223cd2564c185d3a25eb7fe5c37b653edeb8898c02b`.
- Actual ELF: `image-layout/offline-candidates/menu-heart-64e090b5.elf`, SHA256
  `bf578f45e90fce963f844ae8344f2b306554ade8eb62bfd4b23457d956d744db`.
- Independently reconstructed package bytes, kept only in memory: SHA256
  `f96608b343e59f60f09f9bcfecbd687fdb29fbff1ac6c279af5a558107bc42dc`.
  This matches `menu-heart-candidate-placement.json` and its frozen source pins.

## Concrete installed call bytes in the offline package

| Site | Original bytes | Packed bytes | Actual Thumb destination |
| --- | --- | --- | --- |
|83b224|401cc0b2|0ef0c7fd|849db7, next helper12B|
|83b24e|68790028|0ef0b8fd|849dc3, restore helper14B|
|82b400|fdf765fc|1df0aafb|848b59, request gate32B|
|83b2a6|0321|0121|cold current-page default1|

All three destinations are typed STT_FUNC symbols in executable sections and real
instruction entries through the production validator/planner. Their complete
12/14/32-byte bodies match the exact64e input component bytes. The two leaf bodies
also match the source-tested instruction sequences exactly. Adjacent4 bytes on
each side of all four patch sites are unchanged from pinned original stock.
The legacy invalid-ID stub83a964=ff207047, both trajectory BXLR stubs, and every
legacy-HID contract neighbor guard remain correct in reconstructed package bytes.
No validator, linker, planner, runtime or assembly source was edited by this audit.

## Tests at the actual final addresses

1044 native menu comparisons execute the assembled call bytes and actual final
helpers, without installing temporary substitute BLs or recompiling helpers.
They cover every current-byte tap value, every saved-byte value for representative
current states, and original bypass handling. Ordered cycle is
`1,2,5,1,2,5,1`. Stale current3 and saved3/4 recover; current12 tap and explicit
saved12 wake are preserved. Caller saved registers, stack and redzones survive.

516 direct final-address helper cases additionally cover all256 byte values plus
FFFFFFFF/100 inputs. The naked helpers preserve R1-R12, R5, SP and LR. Restore
loads only the saved byte at the supplied stock R5 base, stores5 only for3, and
returns exact CMP R0,#0 NZCV:60000000 for zero,20000000 for nonzero. The next helper
performs the original add/uxtb before3-to5 normalization. All decoded helper
instructions and function lengths remain the exact source ABI.

The actual cold UI initializer executes its default stores:20dbc0/20dbc1 become
1/1 and20dbcc becomes0. Its five unrelated peripheral/resource initialization
callees are explicit no-op substitutes; this is a default-store/call-order test,
not physical display initialization or whole boot proof.

517 native69 handler cases run the actual reconstructed82b400 call, without the
fixture's BL installer. Heart types1/6 take the existing honest refusal ACK and
make no charging-query, timer or driver calls. Other type bytes retain original
packet/call/query/global behavior; realtime action bytes0..4 remain refused.
Checksum/UART and downstream timer/marker/display/mode/sensor boundaries are the
existing explicitly modeled fixture boundaries, never physical operations.

The temporary read-only harness is `/tmp/review_menu_packed.py` (SHA256
`8118fae1eec8d37ec575642c06f973f75efa81677c89e94ebed3aceb81522697`). It reuses the existing actual-method menu and manual-gate fixtures,
loads package bytes verbatim, and emits `/tmp/menu-final-audit.json`. Command:

```
/usr/bin/python3.13 /tmp/review_menu_packed.py analysis/r11c-1304-stock/image-layout/offline-candidates/menu-heart-64e090b5.elf
```

## Source presence versus native installation

The four hooks above are demonstrably present in the offline package. Other
retained exports do not become native producers by being kept in ELF: the same
placement receipt explicitly records notification_publisher_installed=false and
pairable_completion_installed=false. This review does not close those source/
event installation gaps, lifecycle/stack-ready activation, controller completion,
physical behavior or release approval. These package bytes are not flashed or
installed on a device. No image file or Android approval asset was written.

Unverified: the remaining activation sources and hardware behavior.
`complete_activation_manifest=false`, `install_approved=false`, `flash_ready=false`.
