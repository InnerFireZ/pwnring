# Settings compatibility checkpoint

Goal: determine whether the ordinary application settings record's 164→100-byte
save difference is explicitly migrated/defaulted or proved a compatible prefix.

Completed bounded static review: four load/default application functions, two per
original. Original hashes, address/base conventions, exact bodies/literals and SDK
source hashes are in checks.json. Tool: local Capstone decoder on original files;
no new decompiler project or binary mutation. No ROM body read/executed and no
device action. No identity/security/bond/key fields inspected.

Established: both loaders request logical offset0x200; stock12 requests164,
stock17 requests100. Both ignore the low call's return, check only unchanged magic
a1b2c3e5, and report valid on a match. Startup's clear-mapped-call/magic/save branch
runs only on an invalid magic. No valid-record migration appears in these paths.
The same logical first100-byte request is not proof of the same field semantics.

Verified: static extractor passes; two changed-source inputs refused; SDK mapping
header/map pins verified. Full instructions and exact bodies saved. No runtime
regression rerun because no runtime/canonical source changed.

Stopped at bounded function budget with unresolved schema and actual FTL/boot
behavior. No incompatibility asserted and no migration/default layout proposed.
Canonical64e and source/build selection untouched; flash_ready=false.
