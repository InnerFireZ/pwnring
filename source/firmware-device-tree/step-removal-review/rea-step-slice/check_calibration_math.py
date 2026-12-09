#!/usr/bin/env python3
"""Reuse the pinned numeric-CFG proof for two additional calibration entries."""
from pathlib import Path
import hashlib
import importlib.util
import inspect
import json
import sys

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
OLD = HERE.parent / 'calculation-retirement-review/independent-derived-reader/math-boundaries'


def main():
    prior = json.loads((OLD / 'math-checks.json').read_text())
    checker = OLD / 'check_math.py'
    assert hashlib.sha256(checker.read_bytes()).hexdigest() == prior['checker_sha256']
    spec = importlib.util.spec_from_file_location('preserved_numeric_cfg', checker)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    raw = module.ORIGINAL.read_bytes()
    assert hashlib.sha256(raw).hexdigest() == module.PIN
    regions = {
        0x83df7e: ((0x83df2c, 0x83df6e), (0x83df7e, 0x83df84)),
        0x83dee4: ((0x83dee4, 0x83df28),),
    }
    expected = {entry: {a for low, high in spans for a in range(low, high, 2)}
                for entry, spans in regions.items()}
    specs = []
    for entry, spans in regions.items():
        low, high = min(a for a, _ in spans), max(z for _, z in spans)
        arguments = {module.ARM_REG_R0}
        outputs = {module.ARM_REG_R0, module.ARM_REG_R1}
        if entry == 0x83dee4:
            arguments, outputs = outputs, arguments
        specs.append((entry, low, high, len(expected[entry]),
                      hashlib.sha256(raw[low-module.BASE:high-module.BASE]).hexdigest(),
                      arguments, outputs))
    # The unsigned entry shares a tail across a different signed entry. Check
    # its exact disjoint address set instead of requiring a contiguous body.
    before = 'assert sum(i.size for i in seen.values()) == high-low'
    after = 'assert set(seen) == expected_entry_addresses[entry]'
    source = inspect.getsource(module.inspect)
    assert source.count(before) == 1
    adapted = source.replace(before, after)
    namespace = dict(module.__dict__, SPECS=tuple(specs), expected_entry_addresses=expected)
    exec(compile(adapted, '<explicit-calibration-cfg-adapter>', 'exec'), namespace)
    routines = namespace['inspect'](raw)
    bad = bytearray(raw)
    bad[0x83dee4-module.BASE] ^= 1
    try:
        namespace['inspect'](bad)
    except AssertionError:
        pass
    else:
        raise AssertionError('Changed original accepted')
    assert all(not r['global_reads'] and not r['global_writes'] and not r['calls']
               for r in routines)
    report = dict(original_sha256=module.PIN,
                  reused_checker_sha256=prior['checker_sha256'],
                  adapter_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                  single_source_adaptation=dict(before=before, after=after),
                  exact_code_regions={hex(e): [[hex(a), hex(z)] for a, z in spans]
                                      for e, spans in regions.items()},
                  routines=routines, changed_original_refusals=1,
                  no_global_access_or_calls=True, native_execution=False,
                  numeric_bit_exact_semantics_exhaustively_proved=False,
                  canonical_changes=False, retirement_approved=False, flash_ready=False)
    (HERE / 'calibration-math-checks.json').write_text(json.dumps(report, indent=2)+'\n')
    print('PASS:2 additional numeric CFGs,70 instructions; exact disjoint tails; no global access/calls')


if __name__ == '__main__':
    main()
