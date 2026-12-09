# Ordinary settings load/default compatibility

The reviewed application paths do **not** establish that stock12's 164-byte
record and stock17's 100-byte record have compatible field meanings. They do
establish the same logical offset and magic test, with a shorter load in stock17.
There is no explicit valid-record conversion in these load/default paths.
This is neither proof of incompatibility nor a completed boot-transition gate.

Scope: four relevant application functions in the two original R11C_1304 images.
Base address is `0x825fb0`; original hashes and exact bytes/instructions are in
[checks.json](checks.json). No ROM bodies, device data, identity, security, bond,
or key storage were inspected. No binary or canonical runtime source was changed.

| Original | Application loader | Startup/default caller | RAM buffer | Requested bytes |
| --- | --- | --- | --- | --- |
| stock12 | `0x8296a6`, 32 bytes | `0x826904`, 48 bytes | `0x208988` | 164 |
| stock17 | `0x8296ee`, 32 bytes | `0x826904`, 52 bytes | `0x2089a4` | 100 |

Both loaders set R1=`0x200`, R2=the listed size, and R0=the listed RAM buffer,
then call `0x7b1e`. They immediately replace R0 with the RAM-buffer address,
read its first word, and compare only that word with `0xa1b2c3e5`. They return
1 for a match and 0 otherwise. The low call's return value is not checked.
Neither loader branches on an application version, record length, or a field
other than this first word; neither performs a conversion or fills additional
fields within its own body.

In both startup callers, loader return 1 jumps directly to `0x826920`, bypassing
the default branch. Loader return 0 follows this sequence:

1. R0=buffer, R1=current requested size; call `0x3f918`.
2. Write `0xa1b2c3e5` to the buffer's first word.
3. Call the corresponding save helper (`0x8296c6` or `0x82970e`).

The supplied SDK map labels `0x7b1f` as `ftl_load`, `0x7b33` as `ftl_save`,
and `0x3f919` as `__aeabi_memclr4`. Its header declares
`ftl_load(pdata, offset, size)` / `ftl_save(pdata, offset, size)`, returning
zero on success. These are **SDK symbol/API mappings**, not verification of
the actual running ROM, persistence implementation, or clear-helper behavior.
The preexisting [activation-save observations](../activation-save-observations.json)
independently pin the corresponding save requests and their size difference.

Consequently, under the *conditional* assumption that the mapped load supplies
the requested bytes, a stock12 record with the unchanged magic would be admitted
by the stock17 loader without a conversion in these functions. Stock17 requests
the first 100 bytes at the same logical offset; it does not request the final
64 bytes of the former 164-byte extent (`0x264..0x2a3`). This describes requested
extents, not FTL physical granularity, preserved trailing data, or a proven
compatible prefix schema. A successful magic check alone does not prove a
successful or complete load, since the return status is discarded.

Unresolved facts are the meanings/initialization requirements of bytes 4..99,
whether their semantics changed between versions, the purpose of the excluded
64 bytes, and whether later ordinary application initialization compensates for
any change. Those fields and downstream functions were not traversed in this
bounded pass. Actual FTL mapping/error/atomicity behavior and loader/image
transition are separate unproved contracts. No migration or canonical data-layout
change is proposed from this evidence.

Run:

```sh
/usr/bin/python3.13 analysis/r11c-1304-stock/boot-transition-review/settings-compatibility/check_settings.py
```

The checker validates both whole original hashes, decodes the exact application
instructions and PC-relative literals, verifies branch/call/argument patterns,
and refuses two changed original inputs. It also pins the supplied SDK header
and map. This is static extraction; it performs no native execution, ROM read,
FTL emulation, device operation, persistence write, or compatibility simulation.
`compatibility_proved=false`, `flash_ready=false`.
