# Stock17 pairable submission provider

`stock17_pairable.c` implements the request half of `sec_port_apply_pairable`.
It adds no state. Token zero fails without calling the SDK. A nonzero token calls
exactly the already recorded stock17 `gap_set_pairable_mode` submission entry;
return zero maps to `PAIR_PENDING`, and every nonzero cause maps to `PAIR_FAILED`.
It never returns `PAIR_APPLIED` or produces a completion event.

The entry is the existing Thumb `0x83be69` route documented in
`../BINDINGS.md:117`, for original stock17 SHA256
`2d0f480efde36a17bdd1896020fff2a4f2b3105da72077b1d0b9664a29aaf1c2`.
Compilation requires `PWNRING_SELECT_STOCK17_PAIRABLE_SUBMISSION_ABI` and the
existing exact-target/source gates; the macro alone is not image qualification.
The public SDK declaration and return evidence are recorded in
`../../pairable-api-contract/REVIEW.md` and its evidence file. No new native code
inspection or execution established this implementation.

The existing `security_ports.c` still configures pairable/automatic defaults,
NoDisplay IO, OOB and fixed-key safeguards before submission. The actual
`pairing_activation.c` retains token ownership, phase, desired state and timeout
handling. In particular, accepted submission leaves policy pending and closed;
submission success is not proof that the host applied policy. A genuine matching
completion source remains required for an applied transition. This implementation
does not provide, guess or simulate that production completion source.

Run the bounded checker with:

```
/usr/bin/python3.13 analysis/r11c-1304-stock/runtime-port/pairable-binding/check_submission.py
```

`check_submission.check_host(run_command, compiler, temporary_directory)` is the
reusable preparation-check entry point. Its runner accepts an argument list and
returns stdout, raising on nonzero status. It compiles the actual provider body,
actual security ports and actual activation core with ASan/UBSan. Only the one SDK
call expression is replaced with a modeled SDK boundary in a temporary copy;
production source stays unchanged. Its 25 checks cover invalid/max tokens,
submission acceptance/failures, configure failures, default guards, pending-only
behavior, wrong completion token and timeout. No applied completion is synthesized.

The standalone checker additionally pins the existing original/source route,
rejects an unselected compile, and compiles ARMv6-M/Thumb-1. The result records
28 code bytes, 8 cantunwind bytes, zero writable allocation and zero undefined
symbols. These are compile/source checks, not execution of the recorded SDK body.
`submission-checks.json` pins exact tested sources. Production adoption belongs to
the runtime owner and is not performed here.

Unverified: native submission/completion delivery and physical pairing behavior.
No firmware image, approval or release asset is produced; `flash_ready=false`.
