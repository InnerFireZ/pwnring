# Original UART/OTA fallback source ABIs

UART even82dc06/Thumb82dc07 and OTA even82daee/Thumb82daef come from original
read-only write-callback words844fd8/844f14. The selected wrappers preserve seven
arguments: conn, service, attr, write type, uint16 length, data, postproc pointer.
Twelve compiled/native cases run standalone and on the FINAL preferred partial,
checking attrs2/7/invalid, null pointers,16/244/256-byte lengths, returns, redzones,
postproc, SP and saved registers. OTA's low-byte length behavior is preserved.
Native parsers82bd02/82e376 are substituted; updater recovery is not qualified.

Synthetic callback-table changes prove original-entry fallback without recursion;
shared entries are unchanged. Actual registration/activation ownership is still
unproved. Never replace a shared function entry then call it as fallback. The
native seven-argument callback cannot be assigned directly to nine-argument
pwn_uart_write: a reviewed producer adapter must capture qualified epoch/peer and
copy custom packets. OTA/noncustom UART keep their independent original path.

Notify stays UNBOUND: native82df68 copies16 bytes with no reliable status and can
advance producer onto consumer when full. Direct82defc returns submission status,
not delivery. Queue/backpressure/wake/connection/pacing ownership needs proof.
Native LCD83b39c can spin when its status bit never becomes ready. Source-ABI
binding does not qualify bounded CPU progress, physical output or recovery.
