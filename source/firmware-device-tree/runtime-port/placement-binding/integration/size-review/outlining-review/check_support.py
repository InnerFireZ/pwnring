#!/usr/bin/env python3
"""Record compiler support only; never compiles, links, or changes a candidate."""
import hashlib
import json
from pathlib import Path
import subprocess

HERE = Path(__file__).resolve().parent
RUNTIME = HERE.parents[4]
PIN = '168ef091815255d3b28852a0164c2871ef51b621633127465a63c35ce2772f0d'
SOURCE_URL = ('https://github.com/llvm/llvm-project/blob/llvmorg-21.1.8/'
              'llvm/lib/Target/ARM/ARMBaseInstrInfo.cpp#L5690-L5709')


def main():
    candidate = HERE.parent/'remove_redundant_getter/build/placement-staged-candidate.o'
    assert hashlib.sha256(candidate.read_bytes()).hexdigest() == PIN
    existing = json.loads((HERE.parent/'remove_redundant_getter/checks.json').read_text())
    assert existing['candidate_sha256'] == PIN
    assert len(existing['roots']) == 27 and len(existing['staging_exports']) == 2
    attributes = existing['candidate_audit']['cpu_attributes']
    assert 'Tag_CPU_name: "cortex-m0plus"' in attributes
    assert 'Tag_THUMB_ISA_use: Thumb-1' in attributes
    commands = [
        ['/usr/bin/clang', '--version'],
        ['/usr/lib/llvm-21/bin/llc', '--version'],
        ['/usr/bin/clang', '--help'],
        ['/usr/lib/llvm-21/bin/llc', '--help-hidden'],
    ]
    results = []
    for command in commands:
        result = subprocess.run(command, check=True, capture_output=True, text=True)
        output = result.stdout
        if '--help' in command or '--help-hidden' in command:
            output = '\n'.join(line for line in output.splitlines()
                               if 'outlin' in line.lower())+'\n'
        results.append(dict(command=command, output=output))
    assert 'clang version 21.1.8' in results[0]['output']
    assert 'LLVM version 21.1.8' in results[1]['output']
    assert 'AArch64 only' in results[2]['output']
    assert '--enable-machine-outliner' in results[3]['output']
    report = dict(
        candidate_sha256=PIN, raw_flash_bytes=14775,
        candidate_attributes=attributes, installed_tool_checks=results,
        compiler_binary=str(Path('/usr/bin/clang').resolve()),
        compiler_binary_sha256=hashlib.sha256(Path('/usr/bin/clang').read_bytes()).hexdigest(),
        matching_upstream_version='llvmorg-21.1.8', primary_source=SOURCE_URL,
        upstream_function='ARMBaseInstrInfo::isFunctionSafeToOutlineFrom',
        upstream_lines=[5704,5705,5706],
        upstream_excerpt='// FIXME: Thumb1 outlining is not handled\n'
                         'if (MF.getInfo<ARMFunctionInfo>()->isThumb1OnlyFunction())\n'
                         '  return false;',
        reasoning='Pinned Cortex-M0+ object uses Thumb1; matching LLVM backend refuses outlining from Thumb1 functions',
        thumb1_support=False, feature_available_saving_bytes=0,
        compile_configurations_attempted=0, measured_recompile_saving_bytes=None,
        candidate_proposed=False, candidate_changed=False,
        linker_or_gc_lto_icf_invoked=False,
        llvm_distro_source_or_binary_gate_independently_disassembled=False,
        flash_ready=False,
        checker_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest())
    assert hashlib.sha256(candidate.read_bytes()).hexdigest() == PIN
    (HERE/'support.json').write_text(json.dumps(report, indent=2)+'\n')
    print('STOP: matching LLVM21.1.8 ARM backend excludes Thumb1;0 compilations;168ef unchanged')


if __name__ == '__main__':
    main()
