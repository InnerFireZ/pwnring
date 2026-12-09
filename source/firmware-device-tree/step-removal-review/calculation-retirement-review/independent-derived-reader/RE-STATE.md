# Independent derived-reader checkpoint

Completed two original application bodies within max3 budget:83ebd0/58B and
83f8bc/24B. Static checker passes exact body/literal/access/call assertions and
one changed-original refusal. Inputs/instructions/hashes saved.

Direct reads: profile208599/20859d/20859e and accumulator20dbe4u16. Direct global
write: only accumulator20dbe4u16. No direct20dbe1/e2 read.83ebd0's positive path
calls83df6e/83df84/83de78 with2.5/2.9-shaped constant register pairs; effects
remain opaque, not presumed pure. Caller R0return is observable full32sum when
active, unchangedinput when skipped, whereas accumulator stores onlylow16.

Stop at direct footprint. Retained helper purity/ABI and upstream return use not
proved here. No helper/ROM/device execution, native BLE/auth/lifecycle work,
canonical changes or retirement approval. Unknown state preserved. flash_ready=false.
