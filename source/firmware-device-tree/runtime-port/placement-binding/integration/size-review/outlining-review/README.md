# Machine outlining: unsupported Thumb1 target, stop

The installed Clang and LLVM tools report **21.1.8**. In the matching upstream
LLVM21.1.8 ARM backend, `ARMBaseInstrInfo::isFunctionSafeToOutlineFrom` explicitly
returns false for `isThumb1OnlyFunction()`. The pinned168ef candidate identifies
its CPU as `cortex-m0plus` and its instruction set as Thumb-1.
[Primary versioned implementation, lines5690–5709](https://github.com/llvm/llvm-project/blob/llvmorg-21.1.8/llvm/lib/Target/ARM/ARMBaseInstrInfo.cpp#L5690-L5709).

The support prerequisite therefore fails. **No compile configuration was run**,
no size-saving candidate was produced, and no positive-result regression campaign
was warranted. The result is0 bytes available from this reviewed feature, not a
measured zero-difference recompilation.

Installed Clang help exposes `-moutline` for AArch64 only. LLVM's hidden help also
exposes the general machine-outliner switch; that switch's presence is not proof
of Thumb1 support and does not negate the target-specific refusal above. No
attempt was made to bypass the gate, change CPU/ISA, patch LLVM, or try alternative
flags. Matching upstream source was checked, not an independently disassembled
Debian-patched backend implementation; [support.json](support.json) distinguishes
these evidence levels and pins the actual installed compiler executable.

The exact candidate remains
`168ef091815255d3b28852a0164c2871ef51b621633127465a63c35ce2772f0d`,
14775 raw bytes,27 roots+both staging exports, with the same179 functions and
two UNBOUND ports. No function/source/ABI/guard, callback table, object, manifest,
canonical/default flag, or retention policy changed. Its407-byte nominal raw
deficit before native backend bodies/padding remains. No linker, GC, LTO, ICF,
ROM, live/device operation or native auth/lifecycle work occurred.

Reproduce installed-tool metadata and frozen-target checks:

```sh
/usr/bin/python3.13 analysis/r11c-1304-stock/runtime-port/placement-binding/integration/size-review/outlining-review/check_support.py
```

The checker only requests tool version/help, reads the prior pinned target
attributes, and hashes the candidate before/after. The versioned upstream source
link is separately recorded; the checker does not fetch or execute it. This
bounded compiler-feature branch is closed. `flash_ready=false`.
